import time
import uuid
from pathlib import Path

import docker
from docker.errors import APIError, NotFound
from pydantic import BaseModel, Field
from requests.exceptions import ReadTimeout

from app.config import Settings
from app.memory import RedisEventBus, RelationalAuditGraphStore
from app.policy_engine import PIIRedactor


class SandboxExecResult(BaseModel):
    container_name: str
    exit_code: int
    timed_out: bool
    duration_ms: float
    stdout_redacted: str
    pii_detected: list[str] = Field(default_factory=list)
    workspace_mode: str
    network_mode: str
    cleaned_up: bool


class CircuitBreakerLoopResult(BaseModel):
    run_id: str
    final_status: str  # PASS | ESCALATED
    attempts_used: int
    max_retries: int
    attempts: list[SandboxExecResult]
    ceiling_id: int | None = None


class HardenedSandboxRunner:
    """
    Spawns ephemeral hardened runc containers strictly through docker-socket-proxy:
      - Zero egress: network = adlc-sandbox-isolated (internal: true) or 'none'
      - Least privilege: user=1000:1000, cap_drop=['ALL'], no-new-privileges, read_only rootfs
      - Resource guard: mem_limit, nano_cpus, pids_limit, tmpfs /tmp (noexec,nosuid)
      - Circuit Breaker: hard timeout + guaranteed force-remove (0 orphans) + max_retries=3
      - ADLC 2.1: Safe is_relative_to() path guard + auto-logging ESCALATED runs to ceiling_registry
      - PII Redaction: strips secrets/phones/CCCD/emails from output before returning/logging
    """

    def __init__(
        self,
        settings: Settings,
        db: RelationalAuditGraphStore,
        bus: RedisEventBus,
    ):
        self.settings = settings
        self.db = db
        self.bus = bus
        self.client = docker.DockerClient(base_url=settings.docker_host, timeout=15)

    def ping_proxy(self) -> bool:
        try:
            return bool(self.client.ping())
        except (APIError, ConnectionError, OSError, ReadTimeout):
            return False

    def ensure_isolated_network(self) -> str:
        """Ensure the zero-egress internal Docker network exists for ephemeral sandboxes."""
        net_name = self.settings.adlc_sandbox_network
        try:
            self.client.networks.get(net_name)
        except NotFound:
            ipam_pool = docker.types.IPAMPool(subnet="172.29.0.0/16")
            ipam_config = docker.types.IPAMConfig(pool_configs=[ipam_pool])
            try:
                self.client.networks.create(
                    name=net_name,
                    driver="bridge",
                    internal=True,
                    ipam=ipam_config,
                    labels={"adlc.managed": "true"},
                )
            except APIError as exc:
                if "overlaps" not in str(exc).lower():
                    raise
                # Fallback to Docker auto-assigned non-overlapping subnet while preserving internal=True zero-egress
                self.client.networks.create(
                    name=net_name,
                    driver="bridge",
                    internal=True,
                    labels={"adlc.managed": "true", "adlc.ipam_fallback": "auto"},
                )
        return net_name

    def count_active_sandboxes(self) -> int:
        containers = self.client.containers.list(all=True, filters={"label": "adlc.ephemeral=true"})
        return len(containers)

    def prepare_workspace_files(self, run_id: str, files: dict[str, str]) -> Path:
        base = Path(self.settings.adlc_workspace_dir).resolve()
        root = (base / run_id).resolve()
        if not root.is_relative_to(base) or root == base or "/" in run_id or "\\" in run_id or ".." in run_id:
            raise ValueError(f"Invalid run_id workspace path: {run_id}")
        root.mkdir(parents=True, exist_ok=True)
        root.chmod(0o750)
        for rel_path, content in files.items():
            # Prevent path traversal including sibling-prefix escapes (../<run_id>_evil/...)
            target = (root / rel_path).resolve()
            if not target.is_relative_to(root):
                raise ValueError(f"Invalid workspace path traversal: {rel_path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.parent.chmod(0o750)
            target.write_text(content, encoding="utf-8")
            target.chmod(0o640)
        return root

    def ensure_run_workspace(self, run_id: str) -> Path:
        """Guarantee the isolated per-run subpath exists prior to Docker VolumeOptions.Subpath mount."""
        base = Path(self.settings.adlc_workspace_dir).resolve()
        root = (base / run_id).resolve()
        if not root.is_relative_to(base) or root == base or "/" in run_id or "\\" in run_id or ".." in run_id:
            raise ValueError(f"Invalid run_id workspace path: {run_id}")
        root.mkdir(parents=True, exist_ok=True)
        root.chmod(0o750)
        return root

    def build_isolated_mount(self, run_id: str, workspace_mode: str) -> docker.types.Mount:
        """Build a per-run_id isolated Docker Volume Subpath mount preventing cross-run contamination."""
        mount = docker.types.Mount(
            target="/workspace",
            source=self.settings.adlc_workspace_volume,
            type="volume",
            read_only=(workspace_mode == "ro"),
        )
        mount.setdefault("VolumeOptions", {})["Subpath"] = run_id
        return mount

    def run_command(
        self,
        *,
        run_id: str,
        command: list[str],
        workspace_mode: str = "rw",  # rw for DevPod | ro for SecOps/Red-Team
        timeout_sec: int | None = None,
        actor: str = "devpod_sandbox",
        use_none_network: bool = False,
    ) -> SandboxExecResult:
        if workspace_mode not in ("rw", "ro"):
            raise ValueError("workspace_mode must be 'rw' or 'ro'")

        self.ensure_run_workspace(run_id)
        timeout = timeout_sec or self.settings.adlc_sandbox_timeout_sec
        cname = f"adlc-sbx-{run_id[:12]}-{uuid.uuid4().hex[:6]}"
        network_name = "none" if use_none_network else self.settings.adlc_sandbox_network
        isolated_mount = self.build_isolated_mount(run_id, workspace_mode)
        start = time.monotonic()

        container = None
        timed_out = False
        exit_code = -1
        raw_output = ""
        cleaned_up = False

        try:
            container = self.client.containers.run(
                image=self.settings.adlc_sandbox_image,
                command=command,
                name=cname,
                detach=True,
                user="1000:1000",
                working_dir="/workspace",
                network=network_name,
                read_only=True,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                mem_limit=self.settings.adlc_sandbox_mem_limit,
                nano_cpus=int(self.settings.adlc_sandbox_cpus * 1_000_000_000),
                pids_limit=self.settings.adlc_sandbox_pids_limit,
                tmpfs={"/tmp": "rw,noexec,nosuid,size=64m"},  # nosec B108
                mounts=[isolated_mount],
                labels={
                    "adlc.ephemeral": "true",
                    "adlc.run_id": run_id,
                    "adlc.actor": actor,
                    "adlc.mode": workspace_mode,
                    "adlc.isolation": "volume_subpath",
                },
            )
            try:
                wait_res = container.wait(timeout=timeout)
                exit_code = int(wait_res.get("StatusCode", -1))
            except (ReadTimeout, TimeoutError, ConnectionError, OSError):
                timed_out = True
                exit_code = 124
                try:
                    container.kill()
                except APIError:
                    pass

            try:
                raw_output = container.logs(stdout=True, stderr=True).decode("utf-8", errors="replace")
            except APIError:
                raw_output = ""
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                    cleaned_up = True
                except NotFound:
                    cleaned_up = True
                except APIError:
                    cleaned_up = False

        duration_ms = round((time.monotonic() - start) * 1000.0, 2)
        redaction = PIIRedactor.redact(raw_output)
        if redaction.redaction_count > 0:
            self.db.record_pii_audit(
                run_id=run_id,
                actor=actor,
                action="sandbox_stdout_redaction",
                pii_types_detected=redaction.detected_types,
                redacted=True,
                reason=f"Redacted {redaction.redaction_count} PII/secret token(s) from sandbox output",
            )

        self.bus.publish_event(
            run_id=run_id,
            actor=actor,
            event_type="sandbox.executed",
            payload={
                "container": cname,
                "exit_code": exit_code,
                "timed_out": timed_out,
                "duration_ms": duration_ms,
                "workspace_mode": workspace_mode,
                "pii_redacted": redaction.detected_types,
            },
        )

        return SandboxExecResult(
            container_name=cname,
            exit_code=exit_code,
            timed_out=timed_out,
            duration_ms=duration_ms,
            stdout_redacted=redaction.redacted_text[:4000],
            pii_detected=redaction.detected_types,
            workspace_mode=workspace_mode,
            network_mode=network_name,
            cleaned_up=cleaned_up,
        )

    def run_with_circuit_breaker(
        self,
        *,
        run_id: str,
        command: list[str],
        max_retries: int | None = None,
        timeout_sec: int | None = None,
        domain_key: str = "sandbox_tdd",
        model_version: str = "unknown",
    ) -> CircuitBreakerLoopResult:
        limit = max_retries or self.settings.adlc_sandbox_max_retries
        attempts: list[SandboxExecResult] = []
        final_status = "ESCALATED"

        for idx in range(1, limit + 1):
            res = self.run_command(
                run_id=run_id,
                command=command,
                workspace_mode="rw",
                timeout_sec=timeout_sec,
                actor=f"devpod_retry_{idx}",
            )
            attempts.append(res)
            if res.exit_code == 0 and not res.timed_out:
                final_status = "PASS"
                break

        ceiling_id: int | None = None
        if final_status == "ESCALATED":
            last = attempts[-1] if attempts else None
            diagnosis = "missing-check" if (last and last.timed_out) else "model-ceiling"
            cmd_str = " ".join(command)
            ceiling_id = self.db.record_ceiling(
                run_id=run_id,
                domain_key=domain_key,
                title=f"Circuit breaker tripped after {len(attempts)}/{limit} retries: {cmd_str[:120]}",
                diagnosis=diagnosis,
                model_version=model_version,
                failing_check=cmd_str,
                observed_output=(last.stdout_redacted[:1000] if last else ""),
                next_try_hint="Tighten spec/check or re-run after model upgrade on 9Router.",
            )
            self.bus.publish_event(
                run_id=run_id,
                actor="circuit_breaker",
                event_type="sandbox.circuit_breaker_tripped",
                payload={
                    "attempts_used": len(attempts),
                    "max_retries": limit,
                    "status": "ESCALATED",
                    "ceiling_id": ceiling_id,
                    "diagnosis": diagnosis,
                },
            )

        return CircuitBreakerLoopResult(
            run_id=run_id,
            final_status=final_status,
            attempts_used=len(attempts),
            max_retries=limit,
            attempts=attempts,
            ceiling_id=ceiling_id,
        )
