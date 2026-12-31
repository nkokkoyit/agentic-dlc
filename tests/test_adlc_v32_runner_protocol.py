"""ADLC 3.2 — Pluggable Runner Protocol (Pure Control Plane Brain ↔ Standalone CLIProxy Runner) Suite."""

from __future__ import annotations

import ast
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("ADLC_LAZY_INIT", "1")

from app.config import Settings
from app.maas_router import CLIProxyMaaSGateway, select_model_from_available
from app.main_orchestrator import create_app
from app.policy_engine import PolicyEngine
from app.work_order_broker import compute_submission_diff_sha256

MOCK_LIVE_PROXY_MODELS = [
    "gpt-image-2.5",
    "tab_flash_lite_preview",
    "claude-sonnet-5-5",
    "claude-opus-5-5",
    "gemini-4-hydrogen-high",
    "gemini-3.1-flash-lite",
    "gpt-6.2-sol",
    "gpt-6.3-astra",
    "codex-auto-review",
]


class _FakeBus:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def ping(self) -> bool:
        return True

    def get_config_summary(self) -> dict[str, Any]:
        return {"appendonly": "yes", "maxmemory_policy": "noeviction"}

    def publish_event(self, *, run_id: str, actor: str, event_type: str, payload: dict[str, Any], stream: str | None = None) -> str:
        self.events.append({"run_id": run_id, "actor": actor, "event_type": event_type, "payload": payload})
        return f"1-{len(self.events)}"

    def check_and_set_prefix_hash(self, **kwargs: Any) -> bool:
        return False


class _FakeVector:
    def __init__(self) -> None:
        self.gotchas: list[dict[str, Any]] = [
            {
                "gotcha_id": "GOTCHA-HSK-01",
                "title": "Zero innerHTML in frontend JS",
                "severity": "high",
                "tier": "project_local",
                "content": "Use DOM textContent/createElement instead of innerHTML.",
            }
        ]

    def heartbeat(self) -> int:
        return 1

    def count(self) -> int:
        return len(self.gotchas)

    def query(self, query: str, **kwargs: Any) -> list[dict[str, Any]]:
        return list(self.gotchas)

    def upsert_gotcha(self, **kwargs: Any) -> None:
        self.gotchas.append(kwargs)


class _FakeSandbox:
    def ping_proxy(self) -> bool:
        return True

    def count_active_sandboxes(self) -> int:
        return 0

    def ensure_isolated_network(self) -> str:
        return "adlc-sandbox-isolated"


class _FakeDB:
    def __init__(self) -> None:
        self.runners: dict[str, dict[str, Any]] = {}
        self.work_orders: dict[str, dict[str, Any]] = {}
        self.approvals: dict[str, dict[str, Any]] = {}
        self.ceilings: list[dict[str, Any]] = []
        self.rules: list[dict[str, Any]] = [
            {
                "rule_id": "RULE-NO-EVAL",
                "project_id": "hsk-master-webapp",
                "tier": "global_dna",
                "engine": "PYTHON_AST_GUARD",
                "rule_payload": "CALL:eval",
                "status": "ACTIVE",
            }
        ]

    def ping(self) -> bool:
        return True

    def list_crystallized_rules(
        self, *, project_id: str | None = None, statuses: tuple[str, ...] | None = None
    ) -> list[dict[str, Any]]:
        out = []
        for r in self.rules:
            if statuses and r["status"] not in statuses:
                continue
            out.append(r)
        return out

    def upsert_registered_runner(
        self,
        *,
        worker_id: str,
        runner_type: str = "cliproxy_openai",
        capabilities: list[str] | None = None,
        status: str = "ONLINE",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        row = {
            "worker_id": worker_id,
            "runner_type": runner_type,
            "capabilities": capabilities or [],
            "status": status,
            "metadata_json": metadata or {},
            "last_heartbeat_at": datetime.now(UTC).isoformat(),
            "created_at": datetime.now(UTC).isoformat(),
        }
        self.runners[worker_id] = row
        return row

    def list_registered_runners(self) -> list[dict[str, Any]]:
        return list(self.runners.values())

    def create_work_order(self, **kwargs: Any) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        row = {
            **kwargs,
            "status": "QUEUED",
            "attempt": 1,
            "leased_by": None,
            "lease_expires_at": None,
            "submission_json": {},
            "verification_json": {},
            "diff_sha256": "",
            "hitl_approval_id": None,
            "created_at": now,
            "updated_at": now,
        }
        self.work_orders[row["order_id"]] = row
        return dict(row)

    def get_work_order(self, order_id: str) -> dict[str, Any] | None:
        r = self.work_orders.get(order_id)
        return dict(r) if r else None

    def get_work_order_by_hitl(self, hitl_approval_id: str) -> dict[str, Any] | None:
        for r in self.work_orders.values():
            if r.get("hitl_approval_id") == hitl_approval_id:
                return dict(r)
        return None

    def list_work_orders(self, *, project_id: str | None = None, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        out = list(self.work_orders.values())
        if project_id:
            out = [r for r in out if r["project_id"] == project_id]
        if status:
            out = [r for r in out if r["status"] == status.upper()]
        return [dict(r) for r in out[:limit]]

    def lease_next_work_order(self, *, worker_id: str, project_id: str | None = None, lease_ttl_sec: int = 300) -> dict[str, Any] | None:
        for r in self.work_orders.values():
            if r["status"] == "QUEUED" and (not project_id or r["project_id"] == project_id):
                r["status"] = "LEASED"
                r["leased_by"] = worker_id
                r["lease_expires_at"] = datetime.now(UTC).isoformat()
                return dict(r)
        return None

    def heartbeat_work_order(self, *, order_id: str, worker_id: str, lease_ttl_sec: int = 300) -> dict[str, Any] | None:
        r = self.work_orders.get(order_id)
        if not r or r["status"] != "LEASED" or r["leased_by"] != worker_id:
            return None
        r["lease_expires_at"] = datetime.now(UTC).isoformat()
        return dict(r)

    def update_work_order_after_verification(
        self,
        *,
        order_id: str,
        new_status: str,
        submission: dict[str, Any],
        verification: dict[str, Any],
        diff_sha256: str,
        attempt: int,
        context_pack: dict[str, Any],
        hitl_approval_id: str | None = None,
    ) -> dict[str, Any] | None:
        r = self.work_orders.get(order_id)
        if not r:
            return None
        r["status"] = new_status
        r["submission_json"] = submission
        r["verification_json"] = verification
        r["diff_sha256"] = diff_sha256
        r["attempt"] = attempt
        r["context_pack"] = context_pack
        if hitl_approval_id:
            r["hitl_approval_id"] = hitl_approval_id
        if new_status == "QUEUED":
            r["leased_by"] = None
            r["lease_expires_at"] = None
        return dict(r)

    def create_human_approval(self, **kwargs: Any) -> dict[str, Any]:
        row = {
            **kwargs,
            "status": "PENDING",
            "created_at": datetime.now(UTC).isoformat(),
            "resolved_at": None,
            "approver_id": None,
            "rationale": None,
        }
        self.approvals[row["approval_id"]] = row
        return dict(row)

    def list_human_approvals(self, *, status: str | None = "PENDING", run_id: str | None = None) -> list[dict[str, Any]]:
        out = list(self.approvals.values())
        if status:
            out = [a for a in out if a["status"] == status]
        if run_id:
            out = [a for a in out if a["run_id"] == run_id]
        return [dict(a) for a in out]

    def get_human_approval(self, approval_id: str) -> dict[str, Any] | None:
        a = self.approvals.get(approval_id)
        return dict(a) if a else None

    def resolve_human_approval(
        self,
        *,
        approval_id: str,
        decision: str,
        approver_id: str,
        rationale: str,
        expected_diff_sha256: str | None = None,
        auto_gotcha_id: str | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        a = self.approvals.get(approval_id)
        if not a:
            return "NOT_FOUND", None
        if a["status"] != "PENDING":
            return "ALREADY_RESOLVED", None
        if a.get("diff_sha256"):
            if not expected_diff_sha256:
                return "DIFF_REQUIRED", None
            if expected_diff_sha256 != a["diff_sha256"]:
                return "DIFF_MISMATCH", None
        a["status"] = decision
        a["approver_id"] = approver_id
        a["rationale"] = rationale
        a["resolved_at"] = datetime.now(UTC).isoformat()
        return "OK", dict(a)

    def resolve_work_order_hitl(
        self, *, hitl_approval_id: str, decision: str, requeue_feedback: str | None = None
    ) -> dict[str, Any] | None:
        wo = self.get_work_order_by_hitl(hitl_approval_id)
        if not wo:
            return None
        r = self.work_orders[wo["order_id"]]
        if decision == "APPROVED":
            r["status"] = "APPROVED"
        elif requeue_feedback:
            r["status"] = "QUEUED"
            r["leased_by"] = None
            r["attempt"] = int(r["attempt"]) + 1
            r["context_pack"]["previous_failure_feedback"] = f"PO_HITL_REJECTED: {requeue_feedback}"
        else:
            r["status"] = "REJECTED"
        return dict(r)

    def record_ceiling(self, **kwargs: Any) -> int:
        cid = len(self.ceilings) + 1
        self.ceilings.append({"ceiling_id": cid, **kwargs})
        return cid

    def upsert_autonomy_outcome(self, **kwargs: Any) -> dict[str, Any]:
        return {"domain_key": kwargs.get("domain_key"), "status": "PROBATION"}


class _LiveProxyStubMaaS(CLIProxyMaaSGateway):
    def discover_models(self) -> dict[str, Any]:
        return {
            "gateway": "cliproxy",
            "base_url": self.base_url,
            "status": "ok",
            "count": len(MOCK_LIVE_PROXY_MODELS),
            "models": list(MOCK_LIVE_PROXY_MODELS),
        }

    def complete_sync(self, **kwargs: Any) -> dict[str, Any]:
        model = kwargs.get("model_override") or self.get_model_for_role(kwargs.get("role", "secops"))
        return {
            "mode": "live_cliproxy",
            "gateway": "cliproxy",
            "model_id": model,
            "content": '{"approved": true, "summary": "Cross-family diff review passed.", "findings": []}',
            "tokens_in": 95,
            "tokens_out": 28,
            "cost_usd": 0.0004,
        }


def _build_client() -> tuple[TestClient, _FakeDB, _FakeBus]:
    settings = Settings(
        adlc_worker_api_key="wk-secret-32",
        adlc_verifier_api_key="vf-secret-32",
        adlc_admin_api_key="ad-secret-32",
        cliproxy_api_key="cp-live-dummy",
        policy_path=str(Path(__file__).resolve().parent.parent / "policies" / "adlc_policy.yaml"),
    )
    db = _FakeDB()
    bus = _FakeBus()
    vec = _FakeVector()
    maas = _LiveProxyStubMaaS(settings, bus=bus)
    app = create_app(
        settings=settings,
        bus=bus,
        vector_store=vec,
        db_store=db,
        policy_engine=PolicyEngine(settings.policy_path),
        maas_router=maas,
        sandbox_runner=_FakeSandbox(),
        run_startup_hooks=False,
    )
    return TestClient(app), db, bus


def test_zero_overlap_architecture_boundary_between_brain_and_runner() -> None:
    """Enforce hard separation: Brain (app/) never imports runners/, and Runner never imports app/."""
    repo_root = Path(__file__).resolve().parent.parent
    runner_file = repo_root / "runners" / "cliproxy_runner" / "runner.py"
    runner_tree = ast.parse(runner_file.read_text(encoding="utf-8"))
    for node in ast.walk(runner_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("app"), f"Runner must not import Brain module: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("app"), f"Runner must not import Brain module: {node.module}"

    for app_py in (repo_root / "app").glob("*.py"):
        tree = ast.parse(app_py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("runners"), f"Brain must not import Runner: {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("runners"), f"Brain must not import Runner: {node.module}"


def test_dynamic_proxy_model_selection_and_anti_bias_pairing() -> None:
    sel = select_model_from_available(MOCK_LIVE_PROXY_MODELS, role="coder")
    assert sel["selected_model"] == "claude-sonnet-5-5"
    assert sel["selected_family"] == "anthropic"
    assert sel["reviewer_family"] != sel["selected_family"]
    assert sel["anti_bias_verified"] is True
    assert "gpt-image-2.5" not in sel["available_chat_models"]
    assert "tab_flash_lite_preview" not in sel["available_chat_models"]

    # Explicit valid model from proxy
    sel_explicit = select_model_from_available(MOCK_LIVE_PROXY_MODELS, role="coder", requested_model="gpt-6.2-sol")
    assert sel_explicit["selected_model"] == "gpt-6.2-sol"
    assert sel_explicit["selected_family"] == "openai"
    assert sel_explicit["reviewer_family"] != "openai"

    # Fail-closed when requested model is NOT in proxy inventory
    with pytest.raises(ValueError, match="not in the live proxy available models"):
        select_model_from_available(MOCK_LIVE_PROXY_MODELS, role="coder", requested_model="nonexistent-model-999")


def test_full_pluggable_runner_lifecycle_and_hitl_toctou_lock() -> None:
    client, db, _bus = _build_client()
    w_hdr = {"Authorization": "Bearer wk-secret-32"}
    a_hdr = {"Authorization": "Bearer ad-secret-32"}

    # 1. Select live model from proxy via API
    r_sel = client.get("/maas/models/select?role=coder", headers=w_hdr)
    assert r_sel.status_code == 200
    sel_data = r_sel.json()
    assert sel_data["source"] == "live_proxy"
    assert sel_data["selected_model"] == "claude-sonnet-5-5"
    assert sel_data["anti_bias_verified"] is True

    # Invalid requested model returns 400 fail-closed
    r_bad_sel = client.get("/maas/models/select?requested_model=fake-model", headers=w_hdr)
    assert r_bad_sel.status_code == 400

    # 2. External Runner registers with Brain
    r_reg = client.post(
        "/workers/register",
        headers=w_hdr,
        json={"worker_id": "cliproxy-runner-1", "runner_type": "cliproxy_openai", "capabilities": ["git", "python"]},
    )
    assert r_reg.status_code == 200
    assert len(client.get("/workers", headers=w_hdr).json()["runners"]) == 1

    # 3. Brain creates Work Order (injects Gotchas + Active Rules + live proxy model)
    r_wo = client.post(
        "/work-orders",
        headers=w_hdr,
        json={
            "order_id": "wo-hsk-001",
            "project_id": "hsk-master-webapp",
            "repo_url": "https://github.com/nkokkoyit/hsk-master-webapp.git",
            "goal": "Add HSK 3.0 Level 2 vocabulary helper",
            "allowed_paths": ["src/server"],
            "verify_commands": ["pytest -q"],
            "max_retries": 2,
        },
    )
    assert r_wo.status_code == 200
    wo = r_wo.json()["work_order"]
    assert wo["assigned_model"] == "claude-sonnet-5-5"
    assert wo["reviewer_family"] != wo["assigned_family"]
    assert len(wo["context_pack"]["injected_gotchas"]) == 1
    assert len(wo["context_pack"]["active_rules_summary"]) == 1

    # 4. Runner leases Work Order & sends heartbeat
    r_lease = client.post("/workers/lease", headers=w_hdr, json={"worker_id": "cliproxy-runner-1"})
    assert r_lease.status_code == 200
    assert r_lease.json()["leased"] is True
    assert r_lease.json()["work_order"]["order_id"] == "wo-hsk-001"

    r_hb = client.post(
        "/workers/heartbeat",
        headers=w_hdr,
        json={"worker_id": "cliproxy-runner-1", "order_id": "wo-hsk-001", "progress_note": "running tests"},
    )
    assert r_hb.status_code == 200

    # 5. Runner submits clean code -> Brain runs independent verification + cross-family review -> WAITING_HITL
    snapshot = {"src/server/helper.py": "def normalize_word(w: str) -> str:\n    return w.strip()\n"}
    diff_sha = compute_submission_diff_sha256(
        files_snapshot=snapshot,
        git_diff="+def normalize_word(w: str) -> str:",
        changed_files=["src/server/helper.py"],
        commit_sha="abc1234",
    )
    r_sub = client.post(
        "/workers/submit",
        headers=w_hdr,
        json={
            "worker_id": "cliproxy-runner-1",
            "order_id": "wo-hsk-001",
            "branch_name": "adlc/wo-hsk-001",
            "commit_sha": "abc1234",
            "diff_sha256": diff_sha,
            "changed_files": ["src/server/helper.py"],
            "files_snapshot": snapshot,
            "git_diff": "+def normalize_word(w: str) -> str:",
            "model_used": "claude-sonnet-5-5",
            "tokens_in": 450,
            "tokens_out": 120,
            "runner_summary": "Added normalize_word helper with passing tests.",
            "verify_exit_code": 0,
            "enable_cross_family_review": True,
        },
    )
    assert r_sub.status_code == 200
    sub_data = r_sub.json()
    assert sub_data["verification"]["verdict"] == "PASS"
    assert sub_data["verification"]["cross_family_review"]["executed"] is True
    assert sub_data["verification"]["cross_family_review"]["anti_bias_distinct_family"] is True
    assert sub_data["work_order"]["status"] == "WAITING_HITL"
    approval_id = sub_data["hitl_approval"]["approval_id"]

    # 6. Agy (HITL channel) queries /hitl/pending and PO resolves with TOCTOU guard
    pending = client.get("/hitl/pending", headers=a_hdr).json()["approvals"]
    assert any(a["approval_id"] == approval_id for a in pending)

    # Wrong diff_sha256 must fail 409 TOCTOU
    r_tamper = client.post(
        f"/hitl/{approval_id}/resolve",
        headers=a_hdr,
        json={
            "decision": "APPROVED",
            "approver_id": "po_hsk",
            "rationale": "LGTM",
            "expected_diff_sha256": "wrong-sha",
        },
    )
    assert r_tamper.status_code == 409

    # Correct diff_sha256 approves both HITL gate and Work Order
    r_ok = client.post(
        f"/hitl/{approval_id}/resolve",
        headers=a_hdr,
        json={
            "decision": "APPROVED",
            "approver_id": "po_hsk",
            "rationale": "Verified diff and cross-family review.",
            "expected_diff_sha256": diff_sha,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["side_effects"]["work_order"]["status"] == "APPROVED"
    assert db.work_orders["wo-hsk-001"]["status"] == "APPROVED"


def test_independent_verification_blocks_violations_and_triggers_circuit_breaker() -> None:
    client, db, _bus = _build_client()
    w_hdr = {"Authorization": "Bearer wk-secret-32"}

    client.post(
        "/work-orders",
        headers=w_hdr,
        json={
            "order_id": "wo-sec-002",
            "project_id": "hsk-master-webapp",
            "goal": "Update parser safely",
            "allowed_paths": ["src/server"],
            "verify_commands": ["pytest -q"],
            "max_retries": 2,
        },
    )

    # Attempt 1: Runner sneaks in eval() (violates active 0-token RULE-NO-EVAL) + edits .github/workflows
    client.post("/workers/lease", headers=w_hdr, json={"worker_id": "runner-rogue"})
    bad_snap = {"src/server/parser.py": "def parse(x):\n    return eval(x)\n", ".github/workflows/ci.yml": "evil"}
    r_fail1 = client.post(
        "/workers/submit",
        headers=w_hdr,
        json={
            "worker_id": "runner-rogue",
            "order_id": "wo-sec-002",
            "changed_files": ["src/server/parser.py", ".github/workflows/ci.yml"],
            "files_snapshot": bad_snap,
            "model_used": "claude-sonnet-5-5",
            "verify_exit_code": 0,
        },
    )
    assert r_fail1.status_code == 200
    d1 = r_fail1.json()
    assert d1["verification"]["verdict"] == "FAIL"
    reasons1 = " ".join(d1["verification"]["failure_reasons"])
    assert "FORBIDDEN_PRIVILEGED_PATH" in reasons1
    assert "CRYSTALLIZED_RULE_BLOCKED" in reasons1
    # Requeued automatically for attempt 2 with feedback
    assert d1["work_order"]["status"] == "QUEUED"
    assert d1["work_order"]["attempt"] == 2
    assert "previous_failure_feedback" in d1["work_order"]["context_pack"]

    # Attempt 2: Runner uses wrong model -> hits max_retries -> Circuit Breaker ESCALATED + Ceiling + HITL
    client.post("/workers/lease", headers=w_hdr, json={"worker_id": "runner-rogue"})
    r_fail2 = client.post(
        "/workers/submit",
        headers=w_hdr,
        json={
            "worker_id": "runner-rogue",
            "order_id": "wo-sec-002",
            "changed_files": ["src/server/parser.py"],
            "files_snapshot": {"src/server/parser.py": "def parse(x): return x\n"},
            "model_used": "wrong-unassigned-model",
            "verify_exit_code": 0,
        },
    )
    assert r_fail2.status_code == 200
    d2 = r_fail2.json()
    assert d2["work_order"]["status"] == "ESCALATED"
    assert d2["ceiling_id"] == 1
    assert d2["hitl_approval"]["approval_type"] == "work_order_escalation"
    assert len(db.ceilings) == 1
