"""ADLC 2.2 Sprint 1 Verification Suite — Zero-Trust Security, 3-Role RBAC & FinOps Pack.

Self-contained tests using FastAPI TestClient + deterministic in-memory stores so CI runs
without external Postgres, Redis, ChromaDB, or Docker daemon dependencies.
"""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

os.environ["ADLC_LAZY_INIT"] = "1"

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.maas_router import NineRouterMaaSGateway
from app.main_orchestrator import create_app
from app.policy_engine import PolicyEngine
from app.sandbox_runner import HardenedSandboxRunner, SandboxExecResult
from app.smoke_ui import SMOKE_CONSOLE_HTML

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_FILE = str(REPO_ROOT / "policies" / "adlc_policy.yaml")

WORKER_KEY = "test_worker_key_9f8e7d6c5b4a3210"
VERIFIER_KEY = "test_verifier_key_1a2b3c4d5e6f7890"
ADMIN_KEY = "test_admin_key_0011223344556677"


class FakeRedisBus:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.prefix_hashes: dict[str, tuple[str, int]] = {}
        self.budgets: dict[str, dict[str, Any]] = {}

    def ping(self) -> bool:
        return True

    def get_config_summary(self) -> dict[str, Any]:
        return {"appendonly": "yes", "maxmemory_policy": "noeviction"}

    def publish_event(
        self,
        *,
        run_id: str,
        actor: str,
        event_type: str,
        payload: dict[str, Any],
        stream: str | None = None,
    ) -> str:
        self.events.append(
            {"run_id": run_id, "actor": actor, "event_type": event_type, "payload": payload, "stream": stream}
        )
        return f"1700000000000-{len(self.events)}"

    def read_group(self, *, group: str, consumer: str, count: int = 20, stream: str | None = None) -> list[dict]:
        return []

    def ack(self, group: str, msg_ids: list[str], stream: str | None = None) -> int:
        return len(msg_ids)

    def check_and_set_prefix_hash(
        self,
        *,
        run_id: str,
        role: str,
        channel: str,
        digest: str,
        ttl_sec: int = 86400,
    ) -> bool:
        key = f"adlc:prefix:{run_id}:{role}:{channel}"
        prev = self.prefix_hashes.get(key)
        self.prefix_hashes[key] = (digest, ttl_sec)
        return prev is not None and prev[0] != digest

    def get_run_budget_usage(self, run_id: str) -> dict[str, Any]:
        return dict(
            self.budgets.get(
                run_id,
                {"tokens_used": 0, "cost_usd_used": 0.0, "topup_tokens": 0, "topup_usd": 0.0},
            )
        )

    def add_run_budget_usage(
        self,
        *,
        run_id: str,
        tokens: int,
        cost_usd: float,
        ttl_sec: int = 86400,
    ) -> dict[str, Any]:
        cur = self.get_run_budget_usage(run_id)
        cur["tokens_used"] += max(0, int(tokens))
        cur["cost_usd_used"] = round(cur["cost_usd_used"] + max(0.0, float(cost_usd)), 6)
        self.budgets[run_id] = cur
        return dict(cur)

    def grant_run_budget_topup(
        self,
        *,
        run_id: str,
        extra_tokens: int,
        extra_usd: float,
        ttl_sec: int = 86400,
    ) -> dict[str, Any]:
        cur = self.get_run_budget_usage(run_id)
        cur["topup_tokens"] += max(0, int(extra_tokens))
        cur["topup_usd"] = round(cur["topup_usd"] + max(0.0, float(extra_usd)), 6)
        self.budgets[run_id] = cur
        return dict(cur)


class FakeVectorStore:
    def __init__(self) -> None:
        self.gotchas: dict[str, dict[str, Any]] = {}

    def heartbeat(self) -> int:
        return 1

    def count(self) -> int:
        return len(self.gotchas)

    def seed_ats_baseline_gotchas(self) -> int:
        return 0

    def upsert_gotcha(self, **kwargs: Any) -> None:
        self.gotchas[kwargs["gotcha_id"]] = dict(kwargs)

    def query(self, query_text: str, top_k: int = 3, **kwargs: Any) -> list[dict[str, Any]]:
        return [
            {"gotcha_id": gid, "document": g.get("content", ""), "metadata": g, "similarity": 0.9}
            for gid, g in list(self.gotchas.items())[:top_k]
        ]

    def audit_gotchas(self) -> dict[str, Any]:
        return {"total_gotchas": len(self.gotchas), "findings_count": 0, "findings": []}


class FakeDBStore:
    def __init__(self) -> None:
        self.runs: dict[str, dict[str, Any]] = {}
        self.pii_audits: list[dict[str, Any]] = []
        self.traces: list[dict[str, Any]] = []
        self.approvals: dict[str, dict[str, Any]] = {}
        self.autonomy: dict[str, dict[str, Any]] = {}

    def ping(self) -> bool:
        return True

    def ensure_v22_schema(self) -> None:
        return None

    def create_run(self, **kwargs: Any) -> None:
        self.runs[kwargs["run_id"]] = dict(kwargs)

    def record_pii_audit(self, **kwargs: Any) -> int:
        self.pii_audits.append(dict(kwargs))
        return len(self.pii_audits)

    def record_trace(self, **kwargs: Any) -> None:
        self.traces.append(dict(kwargs))

    def create_human_approval(
        self,
        *,
        approval_id: str,
        run_id: str,
        debate_id: int | None = None,
        approval_type: str = "tier3_decision",
        domain_key: str = "general",
        diff_sha256: str = "",
        summary: str = "",
        payload: dict[str, Any] | None = None,
        ttl_hours: int = 24,
    ) -> dict[str, Any]:
        rec = {
            "approval_id": approval_id,
            "run_id": run_id,
            "debate_id": debate_id,
            "approval_type": approval_type,
            "domain_key": domain_key,
            "status": "PENDING",
            "diff_sha256": diff_sha256,
            "summary": summary,
            "payload_json": payload or {},
            "expires_at": datetime.now(UTC) + timedelta(hours=ttl_hours),
        }
        self.approvals[approval_id] = rec
        return dict(rec)

    def promote_autonomy_grant(self, **kwargs: Any) -> dict[str, Any]:
        self.autonomy[kwargs["domain_key"]] = {"current_tier": "tier_2", **kwargs}
        return self.autonomy[kwargs["domain_key"]]

    def upsert_autonomy_outcome(self, **kwargs: Any) -> dict[str, Any]:
        self.autonomy[kwargs["domain_key"]] = dict(kwargs)
        return dict(kwargs)

    def get_overview_tables(self) -> dict[str, Any]:
        return {
            "debate_records": [],
            "agent_traces": self.traces,
            "pdca_metrics": [],
            "pii_access_audit": self.pii_audits,
            "ceiling_registry": [],
            "human_approvals": list(self.approvals.values()),
        }

    def get_prometheus_metrics(self) -> str:
        return "adlc_runs_total 1\nadlc_hitl_approvals_pending 0\n"


class FakeSandboxRunner:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def ping_proxy(self) -> bool:
        return True

    def count_active_sandboxes(self) -> int:
        return 0

    def ensure_isolated_network(self) -> str:
        return "adlc-sandbox-isolated"

    def prepare_workspace_files(self, run_id: str, files: dict[str, str]) -> Path:
        return Path(f"/tmp/{run_id}")  # nosec B108

    def run_command(self, **kwargs: Any) -> SandboxExecResult:
        self.calls.append(dict(kwargs))
        return SandboxExecResult(
            container_name="adlc-sbx-fake",
            exit_code=0,
            timed_out=False,
            duration_ms=12.5,
            stdout_redacted="ok",
            pii_detected=[],
            workspace_mode=kwargs["workspace_mode"],
            network_mode="adlc-sandbox-isolated",
            cleaned_up=True,
        )


@pytest.fixture
def env_bundle():
    settings = Settings(
        adlc_env="sandbox",
        policy_path=POLICY_FILE,
        adlc_worker_api_key=WORKER_KEY,
        adlc_verifier_api_key=VERIFIER_KEY,
        adlc_admin_api_key=ADMIN_KEY,
        cliproxy_api_key="",
        nine_router_api_key="",
    )
    bus = FakeRedisBus()
    vec = FakeVectorStore()
    db = FakeDBStore()
    policy = PolicyEngine(POLICY_FILE)
    sbx = FakeSandboxRunner()
    maas = NineRouterMaaSGateway(settings, bus=bus)
    app = create_app(
        settings=settings,
        bus=bus,
        vector_store=vec,
        db_store=db,
        policy_engine=policy,
        maas_router=maas,
        sandbox_runner=sbx,
        run_startup_hooks=False,
    )
    return {
        "client": TestClient(app),
        "settings": settings,
        "bus": bus,
        "vec": vec,
        "db": db,
        "maas": maas,
        "sbx": sbx,
    }


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_rbac_fail_closed_and_three_role_matrix(env_bundle):
    c: TestClient = env_bundle["client"]

    # Public probes remain open
    assert c.get("/livez").status_code == 200
    assert c.get("/").status_code == 200

    # Protected endpoints reject missing or wrong Bearer token with 401
    assert c.get("/metrics").status_code == 401
    assert c.post("/runs", json={"run_id": "r1", "goal_description": "test"}).status_code == 401
    assert c.get("/metrics", headers=_hdr("wrong_token")).status_code == 401

    # Verifier: allowed on read-only endpoints and :ro sandbox without file writes
    assert c.get("/metrics", headers=_hdr(VERIFIER_KEY)).status_code == 200
    assert c.get("/readyz", headers=_hdr(VERIFIER_KEY)).status_code == 200
    assert (
        c.post(
            "/sandbox/exec",
            headers=_hdr(VERIFIER_KEY),
            json={"run_id": "r1", "command": ["pytest"], "workspace_mode": "ro"},
        ).status_code
        == 200
    )
    # Verifier: blocked on :rw sandbox, workspace file writes, /runs, and /autonomy/promote
    assert (
        c.post(
            "/sandbox/exec",
            headers=_hdr(VERIFIER_KEY),
            json={"run_id": "r1", "command": ["pytest"], "workspace_mode": "rw"},
        ).status_code
        == 403
    )
    assert (
        c.post(
            "/sandbox/exec",
            headers=_hdr(VERIFIER_KEY),
            json={"run_id": "r1", "command": ["pytest"], "workspace_mode": "ro", "files": {"a.py": "x=1"}},
        ).status_code
        == 403
    )
    assert c.post("/runs", headers=_hdr(VERIFIER_KEY), json={"run_id": "r1", "goal_description": "x"}).status_code == 403
    assert (
        c.post(
            "/autonomy/promote",
            headers=_hdr(VERIFIER_KEY),
            json={"domain_key": "hsk", "model_version": "m1", "evidence": "ok"},
        ).status_code
        == 403
    )

    # Worker: allowed on /runs & :rw sandbox, blocked on /autonomy/promote & /autonomy/record
    assert c.post("/runs", headers=_hdr(WORKER_KEY), json={"run_id": "r1", "goal_description": "x"}).status_code == 200
    assert (
        c.post(
            "/sandbox/exec",
            headers=_hdr(WORKER_KEY),
            json={"run_id": "r1", "command": ["pytest"], "workspace_mode": "rw", "files": {"a.py": "x=1"}},
        ).status_code
        == 200
    )
    assert (
        c.post(
            "/autonomy/promote",
            headers=_hdr(WORKER_KEY),
            json={"domain_key": "hsk", "model_version": "m1", "evidence": "ok"},
        ).status_code
        == 403
    )
    assert (
        c.post(
            "/autonomy/record",
            headers=_hdr(WORKER_KEY),
            json={"domain_key": "hsk", "model_version": "m1", "human_override": False},
        ).status_code
        == 403
    )

    # Human Admin: allowed on /autonomy/promote and /autonomy/record
    assert (
        c.post(
            "/autonomy/promote",
            headers=_hdr(ADMIN_KEY),
            json={"domain_key": "hsk", "model_version": "m1", "evidence": "verified"},
        ).status_code
        == 200
    )


def test_rbac_fail_closed_when_keys_unconfigured():
    settings = Settings(policy_path=POLICY_FILE, adlc_worker_api_key="", adlc_verifier_api_key="", adlc_admin_api_key="")
    app = create_app(
        settings=settings,
        bus=FakeRedisBus(),
        vector_store=FakeVectorStore(),
        db_store=FakeDBStore(),
        policy_engine=PolicyEngine(POLICY_FILE),
        maas_router=NineRouterMaaSGateway(settings),
        sandbox_runner=FakeSandboxRunner(),
        run_startup_hooks=False,
    )
    c = TestClient(app)
    assert c.get("/metrics", headers=_hdr("")).status_code == 401
    assert c.get("/metrics", headers=_hdr("any-key")).status_code == 401


def test_pii_redactor_covers_system_user_and_messages_with_expanded_secrets(env_bundle):
    c: TestClient = env_bundle["client"]
    db: FakeDBStore = env_bundle["db"]

    captured: dict[str, Any] = {}
    orig_complete = env_bundle["maas"].complete_sync

    def spy_complete(**kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        return orig_complete(**kwargs)

    with patch.object(env_bundle["maas"], "complete_sync", side_effect=spy_complete):
        r = c.post(
            "/maas/complete",
            headers=_hdr(WORKER_KEY),
            json={
                "run_id": "run-pii-1",
                "role": "planner",
                "system_prompt": "DB is postgresql://admin:secret@db.internal:5432/prod and AWS AKIAIOSFODNN7EXAMPLE",
                "user_prompt": "Contact 0912345678 CCCD 001095012345",
                "messages": [
                    {
                        "role": "user",
                        "content": (
                            "Token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
                            "and -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
                        ),
                    }
                ],
            },
        )
    assert r.status_code == 200
    body = r.json()
    assert body["input_pii_redacted"] is True
    assert "AKIAIOSFODNN7EXAMPLE" not in captured["system_prompt"]
    assert "postgresql://admin:secret" not in captured["system_prompt"]
    assert "0912345678" not in captured["user_prompt"]
    assert "eyJhbGci" not in captured["messages"][0]["content"]
    assert "BEGIN RSA PRIVATE KEY" not in captured["messages"][0]["content"]
    assert len(db.pii_audits) == 1
    detected = set(db.pii_audits[0]["pii_types_detected"])
    assert {"aws_access_key", "db_connection_uri", "vn_phone", "vn_cccd", "jwt_token", "private_key_pem"} <= detected


def test_finops_cached_tokens_discount_and_redis_prefix_ttl():
    bus = FakeRedisBus()
    settings = Settings(policy_path=POLICY_FILE)
    router = NineRouterMaaSGateway(settings, bus=bus, prefix_ttl_sec=86400, cached_discount_ratio=0.25)

    # claude-sonnet-4 input is $3.00 / 1M tokens -> 1M uncached = $3.00, 1M cached @ 25% = $0.75
    full_cost = router.estimate_cost("anthropic/claude-sonnet-4", tokens_in=1_000_000, tokens_out=0, cached_tokens=0)
    cached_cost = router.estimate_cost(
        "anthropic/claude-sonnet-4", tokens_in=1_000_000, tokens_out=0, cached_tokens=1_000_000, cached_discount_ratio=0.25
    )
    assert full_cost == pytest.approx(3.0, rel=1e-6)
    assert cached_cost == pytest.approx(0.75, rel=1e-6)

    # Redis-backed R3 prefix hash stores with 86400s TTL and flags mutation
    changed1, _ = router.check_cache_prefix("run-r3", "planner", "Stable prompt v1")
    changed2, _ = router.check_cache_prefix("run-r3", "planner", "Stable prompt v1")
    changed3, _ = router.check_cache_prefix("run-r3", "planner", "Mutated prompt v2")
    assert changed1 is False
    assert changed2 is False
    assert changed3 is True
    assert bus.prefix_hashes["adlc:prefix:run-r3:planner:worker"][1] == 86400


def test_finops_runtime_budget_80pct_downgrade_and_100pct_hard_stop_hitl(env_bundle):
    c: TestClient = env_bundle["client"]
    bus: FakeRedisBus = env_bundle["bus"]
    db: FakeDBStore = env_bundle["db"]

    # 1. Under 80% ($0.50 / $2.00) -> keeps requested 'planner' role
    bus.budgets["run-finops"] = {"tokens_used": 10000, "cost_usd_used": 0.50, "topup_tokens": 0, "topup_usd": 0.0}
    r1 = c.post(
        "/maas/complete",
        headers=_hdr(WORKER_KEY),
        json={"run_id": "run-finops", "role": "planner", "system_prompt": "sys", "user_prompt": "hello"},
    )
    assert r1.status_code == 200
    assert r1.json()["effective_role"] == "planner"
    assert r1.json()["graceful_downgraded"] is False

    # 2. At 85% ($1.70 / $2.00) -> gracefully downgrades 'planner' to 'code_small'
    bus.budgets["run-finops"] = {"tokens_used": 50000, "cost_usd_used": 1.70, "topup_tokens": 0, "topup_usd": 0.0}
    r2 = c.post(
        "/maas/complete",
        headers=_hdr(WORKER_KEY),
        json={"run_id": "run-finops", "role": "planner", "system_prompt": "sys", "user_prompt": "hello"},
    )
    assert r2.status_code == 200
    assert r2.json()["requested_role"] == "planner"
    assert r2.json()["effective_role"] == "code_small"
    assert r2.json()["graceful_downgraded"] is True

    # 3. At 100% ($2.00 / $2.00) -> HTTP 429 hard stop + opens Tier 3 HITL budget_topup ticket
    bus.budgets["run-finops"] = {"tokens_used": 90000, "cost_usd_used": 2.00, "topup_tokens": 0, "topup_usd": 0.0}
    r3 = c.post(
        "/maas/complete",
        headers=_hdr(WORKER_KEY),
        json={"run_id": "run-finops", "role": "planner", "system_prompt": "sys", "user_prompt": "hello"},
    )
    assert r3.status_code == 429
    detail = r3.json()["detail"]
    assert detail["code"] == "BUDGET_EXCEEDED_TIER3_HITL"
    approval_id = detail["approval_id"]
    assert approval_id in db.approvals
    assert db.approvals[approval_id]["approval_type"] == "budget_topup"
    assert db.approvals[approval_id]["status"] == "PENDING"


def test_maas_retry_backoff_and_fallback_to_code_small():
    settings = Settings(
        policy_path=POLICY_FILE,
        cliproxy_api_key="",
        nine_router_api_key="live-test-key",
        adlc_model_planner="anthropic/claude-sonnet-4",
        adlc_model_code_small="qwen/qwen-2.5-coder-32b-instruct",
    )
    router = NineRouterMaaSGateway(settings, retry_max_attempts=3, retry_base_delay_sec=0.0)

    req = httpx.Request("POST", "http://nine-router:20128/v1/chat/completions")
    resp_429 = httpx.Response(429, request=req)
    resp_503 = httpx.Response(503, request=req)
    resp_ok = httpx.Response(
        200,
        request=req,
        json={
            "choices": [{"message": {"content": "fallback ok"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20, "prompt_tokens_details": {"cached_tokens": 60}},
        },
    )

    with patch("httpx.Client.post", side_effect=[resp_429, resp_503, resp_ok]):
        res = router.complete_sync(role="planner", system_prompt="sys", user_prompt="hi", run_id="run-retry")

    assert res["fallback_used"] is True
    assert res["retries_used"] == 2
    assert res["model_id"] == "qwen/qwen-2.5-coder-32b-instruct"
    assert res["cached_tokens"] == 60


def test_sandbox_zero_trust_subpath_isolation_and_0750_permissions(tmp_path: Path):
    settings = Settings(policy_path=POLICY_FILE, adlc_workspace_dir=str(tmp_path))
    with patch("docker.DockerClient", return_value=MagicMock()):
        runner = HardenedSandboxRunner(settings, FakeDBStore(), FakeRedisBus())

    root = runner.prepare_workspace_files("run-iso-01", {"sub/test.py": "print(1)"})
    assert stat.S_IMODE(root.stat().st_mode) == 0o750
    assert stat.S_IMODE((root / "sub").stat().st_mode) == 0o750
    assert stat.S_IMODE((root / "sub" / "test.py").stat().st_mode) == 0o640

    # Sibling-prefix traversal and slash in run_id must be rejected
    with pytest.raises(ValueError, match="Invalid workspace path traversal"):
        runner.prepare_workspace_files("run-iso-01", {"../run-iso-01_evil/pwn.py": "x"})
    with pytest.raises(ValueError, match="Invalid run_id"):
        runner.prepare_workspace_files("../escape", {"a.py": "x"})

    # Isolated Docker Mount uses VolumeOptions.Subpath strictly equal to run_id
    mount_rw = runner.build_isolated_mount("run-iso-01", "rw")
    mount_ro = runner.build_isolated_mount("run-iso-01", "ro")
    assert mount_rw["Target"] == "/workspace"
    assert mount_rw["VolumeOptions"]["Subpath"] == "run-iso-01"
    assert mount_rw["ReadOnly"] is False
    assert mount_ro["ReadOnly"] is True


def test_static_security_invariants_dockerfile_schema_and_smoke_ui():
    dockerfile = (REPO_ROOT / "Dockerfile.orchestrator").read_text(encoding="utf-8")
    assert "USER 1000:1000" in dockerfile

    schema = (REPO_ROOT / "init-db.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS human_approvals" in schema
    assert "debate_records" in schema and "ON DELETE RESTRICT" in schema
    assert "REFERENCES audit_runs(run_id) ON DELETE CASCADE" not in schema

    assert "innerHTML" not in SMOKE_CONSOLE_HTML
    assert "adlcToken" in SMOKE_CONSOLE_HTML
