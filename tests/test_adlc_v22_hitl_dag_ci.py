"""ADLC 2.2 Sprint 2 Verification Suite — Closed-Loop HITL, Domain-Agnostic DAG & 0-Token Contract Parity."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

os.environ["ADLC_LAZY_INIT"] = "1"

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.maas_router import NineRouterMaaSGateway
from app.main_orchestrator import create_app
from app.policy_engine import PolicyEngine
from tests.test_adlc_v22_security_finops import (
    ADMIN_KEY,
    POLICY_FILE,
    VERIFIER_KEY,
    WORKER_KEY,
    FakeDBStore,
    FakeRedisBus,
    FakeSandboxRunner,
    FakeVectorStore,
    _hdr,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class ClosedLoopFakeDBStore(FakeDBStore):
    """Extends FakeDBStore with full debate & human_approvals resolution semantics for Sprint 2 tests."""

    def __init__(self) -> None:
        super().__init__()
        self.debates: list[dict[str, Any]] = []
        self.override_calls: list[dict[str, Any]] = []

    def get_autonomy_grant(self, domain_key: str) -> dict[str, Any] | None:
        return self.autonomy.get(domain_key)

    def record_debate(self, record: dict[str, Any]) -> int:
        rec = dict(record)
        rec["debate_id"] = len(self.debates) + 1
        self.debates.append(rec)
        return rec["debate_id"]

    def get_debate_records(self, run_id: str) -> list[dict[str, Any]]:
        return [d for d in self.debates if d["run_id"] == run_id]

    def expire_overdue_approvals(self) -> int:
        now = datetime.now(UTC)
        expired = 0
        for rec in self.approvals.values():
            if rec["status"] == "PENDING" and rec["expires_at"] < now:
                rec["status"] = "EXPIRED"
                rec["resolved_at"] = now
                expired += 1
        return expired

    def get_human_approval(self, approval_id: str) -> dict[str, Any] | None:
        self.expire_overdue_approvals()
        rec = self.approvals.get(approval_id)
        return dict(rec) if rec else None

    def list_human_approvals(
        self,
        *,
        status: str | None = "PENDING",
        run_id: str | None = None,
    ) -> list[dict[str, Any]]:
        self.expire_overdue_approvals()
        out = []
        for rec in self.approvals.values():
            if status is not None and rec["status"] != status:
                continue
            if run_id is not None and rec["run_id"] != run_id:
                continue
            out.append(dict(rec))
        return out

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
        self.expire_overdue_approvals()
        rec = self.approvals.get(approval_id)
        if not rec:
            return "NOT_FOUND", None
        if rec["status"] == "EXPIRED":
            return "EXPIRED", dict(rec)
        if rec["status"] != "PENDING":
            return "ALREADY_RESOLVED", dict(rec)
        stored_sha = str(rec.get("diff_sha256") or "")
        if stored_sha and expected_diff_sha256 is None:
            return "DIFF_REQUIRED", dict(rec)
        if stored_sha and expected_diff_sha256 != stored_sha:
            return "DIFF_MISMATCH", dict(rec)

        rec["status"] = decision
        rec["approver_id"] = approver_id
        rec["decision_rationale"] = rationale
        rec["auto_gotcha_id"] = auto_gotcha_id
        rec["resolved_at"] = datetime.now(UTC)
        return "OK", dict(rec)

    def upsert_autonomy_outcome(self, **kwargs: Any) -> dict[str, Any]:
        self.override_calls.append(dict(kwargs))
        return super().upsert_autonomy_outcome(**kwargs)


@pytest.fixture
def hitl_env():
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
    db = ClosedLoopFakeDBStore()
    policy = PolicyEngine(POLICY_FILE)
    maas = NineRouterMaaSGateway(settings, bus=bus)
    app = create_app(
        settings=settings,
        bus=bus,
        vector_store=vec,
        db_store=db,
        policy_engine=policy,
        maas_router=maas,
        sandbox_runner=FakeSandboxRunner(),
        run_startup_hooks=False,
    )
    return {"client": TestClient(app), "bus": bus, "vec": vec, "db": db}


def test_hitl_closed_loop_anti_toctou_and_reject_auto_gotcha(hitl_env):
    c: TestClient = hitl_env["client"]
    vec: FakeVectorStore = hitl_env["vec"]
    db: ClosedLoopFakeDBStore = hitl_env["db"]

    # 1. Trigger Tier 3 escalation via Hard Veto PII -> auto-creates PENDING human_approvals ticket with diff_sha256
    r_dec = c.post(
        "/decision/evaluate",
        headers=_hdr(WORKER_KEY),
        json={
            "run_id": "run-hitl-1",
            "topic": "Expose unmasked learner phone in leaderboard",
            "domain_key": "hsk_privacy",
            "diff_sha256": "sha256:abc123def456",
            "proposals": [
                {
                    "option_id": "raw_phone",
                    "agent_role": "techlead",
                    "model_id": "anthropic/claude-sonnet-4",
                    "summary": "Show raw phone",
                    "sla_score": 9.0,
                    "cost_score": 1.0,
                    "security_risk": 9.5,
                    "reversibility": 8.0,
                    "exposes_unencrypted_pii": True,
                }
            ],
        },
    )
    assert r_dec.status_code == 200
    dec = r_dec.json()
    assert dec["escalated_to_human"] is True
    approval_id = dec["approval_id"]
    assert approval_id is not None
    assert dec["diff_sha256"] == "sha256:abc123def456"

    # Pending queue shows the ticket
    r_pend = c.get("/hitl/pending", headers=_hdr(VERIFIER_KEY))
    assert r_pend.status_code == 200
    assert any(a["approval_id"] == approval_id for a in r_pend.json()["approvals"])

    # 2. RBAC: worker & verifier cannot resolve approvals (403)
    assert (
        c.post(
            f"/hitl/{approval_id}/resolve",
            headers=_hdr(WORKER_KEY),
            json={"decision": "APPROVED", "approver_id": "bot", "rationale": "self-approve"},
        ).status_code
        == 403
    )

    # 3. Anti-TOCTOU: mismatched diff_sha256 rejected with 409 CONFLICT
    r_toctou = c.post(
        f"/hitl/{approval_id}/resolve",
        headers=_hdr(ADMIN_KEY),
        json={
            "decision": "APPROVED",
            "approver_id": "cto_anh",
            "rationale": "looks ok",
            "expected_diff_sha256": "sha256:TAMPERED_HASH",
        },
    )
    assert r_toctou.status_code == 409
    assert r_toctou.json()["detail"]["code"] == "DIFF_SHA256_MISMATCH_TOCTOU"

    # 4. Human Admin REJECT with matching diff_sha256 -> auto-creates R7 Scoped Gotcha + records override
    r_rej = c.post(
        f"/hitl/{approval_id}/resolve",
        headers=_hdr(ADMIN_KEY),
        json={
            "decision": "REJECTED",
            "approver_id": "cto_anh",
            "rationale": "Vi phạm NĐ 13/2023: tuyệt đối không lộ SĐT thô trên bảng xếp hạng công khai.",
            "expected_diff_sha256": "sha256:abc123def456",
            "model_version": "claude-sonnet-4",
        },
    )
    assert r_rej.status_code == 200
    body = r_rej.json()
    assert body["approval"]["status"] == "REJECTED"
    gotcha_id = body["side_effects"]["auto_gotcha_id"]
    assert gotcha_id in vec.gotchas
    assert vec.gotchas[gotcha_id]["scope_domains"] == "hsk_privacy"
    assert len(db.override_calls) == 1
    assert db.override_calls[0]["human_override"] is True


def test_hitl_fail_closed_ttl_expiry_and_budget_topup_resume(hitl_env):
    c: TestClient = hitl_env["client"]
    bus: FakeRedisBus = hitl_env["bus"]
    db: ClosedLoopFakeDBStore = hitl_env["db"]

    # 1. Fail-Closed TTL: overdue PENDING approval returns 410 GONE and auto-transitions to EXPIRED
    db.create_human_approval(
        approval_id="hitl-expired-01",
        run_id="run-ttl",
        approval_type="tier3_decision",
        domain_key="hsk",
        diff_sha256="sha256:old",
        summary="Expired ticket",
        ttl_hours=1,
    )
    db.approvals["hitl-expired-01"]["expires_at"] = datetime.now(UTC) - timedelta(minutes=5)

    r_exp = c.post(
        "/hitl/hitl-expired-01/resolve",
        headers=_hdr(ADMIN_KEY),
        json={
            "decision": "APPROVED",
            "approver_id": "cto_anh",
            "rationale": "late sign-off",
            "expected_diff_sha256": "sha256:old",
        },
    )
    assert r_exp.status_code == 410
    assert r_exp.json()["detail"]["code"] == "APPROVAL_TTL_EXPIRED"
    assert db.approvals["hitl-expired-01"]["status"] == "EXPIRED"

    # 2. Budget 100% hard-stop -> admin APPROVES budget_topup -> /maas/complete resumes with HTTP 200
    bus.budgets["run-topup"] = {"tokens_used": 95000, "cost_usd_used": 2.00, "topup_tokens": 0, "topup_usd": 0.0}
    r_blocked = c.post(
        "/maas/complete",
        headers=_hdr(WORKER_KEY),
        json={"run_id": "run-topup", "role": "planner", "system_prompt": "sys", "user_prompt": "hi"},
    )
    assert r_blocked.status_code == 429
    budget_approval_id = r_blocked.json()["detail"]["approval_id"]

    r_topup = c.post(
        f"/hitl/{budget_approval_id}/resolve",
        headers=_hdr(ADMIN_KEY),
        json={
            "decision": "APPROVED",
            "approver_id": "cto_anh",
            "rationale": "Approve extra $2.00 budget to finish HSK v1.2 PR",
            "topup_usd": 2.00,
            "topup_tokens": 100000,
        },
    )
    assert r_topup.status_code == 200
    assert r_topup.json()["side_effects"]["budget_usage"]["topup_usd"] == pytest.approx(2.00)

    r_resumed = c.post(
        "/maas/complete",
        headers=_hdr(WORKER_KEY),
        json={"run_id": "run-topup", "role": "planner", "system_prompt": "sys", "user_prompt": "continue"},
    )
    assert r_resumed.status_code == 200
    assert r_resumed.json()["effective_role"] == "planner"


def test_domain_agnostic_dag_planner_for_hsk_and_generic_repos(hitl_env):
    c: TestClient = hitl_env["client"]

    # HSK goal should generate HSK full-stack DAG (NOT hardcoded ATS schema/CV parser!)
    r_hsk = c.post(
        "/dag/plan",
        headers=_hdr(WORKER_KEY),
        json={
            "goal": "Nâng cấp HSK Master WebApp v1.2 đồng bộ Tab 6 Thi thử và Rate Limiting",
            "domain": "hsk",
            "repo_structure": ["src/server", "src/web", "docs", "tests"],
        },
    )
    assert r_hsk.status_code == 200
    plan = r_hsk.json()
    assert plan["route_mode"] == "full_dag"
    assert plan["use_swarm"] is True
    task_ids = [n["task_id"] for n in plan["nodes"]]
    assert "T1_BACKEND_CORE" in task_ids
    assert "T2_FRONTEND_SYNC" in task_ids
    assert "T4_CONTRACT_PARITY_RO" in task_ids
    assert "T3_AI_PARSER" not in task_ids
    assert any("Contract-to-UI Parity" in s for s in plan["verification_harness_step0"])

    # ATS goal preserves backward-compatible ATS swarm DAG
    r_ats = c.post(
        "/dag/plan",
        headers=_hdr(WORKER_KEY),
        json={"goal": "Xây dựng hệ thống ATS TopCV với CV PDF parser"},
    )
    assert r_ats.status_code == 200
    assert "T3_AI_PARSER" in [n["task_id"] for n in r_ats.json()["nodes"]]


def test_zero_token_contract_parity_catches_v211_drift_and_passes_when_synced(hitl_env):
    c: TestClient = hitl_env["client"]

    backend_py = """
@app.get("/api/health")
def health(): pass

@app.post("/api/exam/start")
def start_exam(): pass

@app.post("/api/exam/{session_id}/submit")
def submit_exam(session_id: str): pass
"""
    incomplete_openapi = "### GET `/api/health`\n### POST `/api/exam/start`\n"
    incomplete_js = "fetch('/api/exam/start', {method:'POST'});"

    r_fail = c.post(
        "/verify/contract-parity",
        headers=_hdr(VERIFIER_KEY),
        json={
            "backend_code": backend_py,
            "openapi_markdown": incomplete_openapi,
            "frontend_js": incomplete_js,
        },
    )
    assert r_fail.status_code == 200
    d_fail = r_fail.json()
    assert d_fail["passed"] is False
    assert d_fail["llm_tokens_used"] == 0
    assert "POST /api/exam/{}/submit" in d_fail["missing_in_openapi"]
    assert "/api/exam/{}/submit" in d_fail["missing_in_frontend"]

    synced_openapi = "### GET `/api/health`\n### POST `/api/exam/start`\n### POST `/api/exam/{session_id}/submit`\n"
    synced_js = "fetch('/api/exam/start'); fetch(`/api/exam/${sid}/submit`);"
    r_ok = c.post(
        "/verify/contract-parity",
        headers=_hdr(VERIFIER_KEY),
        json={
            "backend_code": backend_py,
            "openapi_markdown": synced_openapi,
            "frontend_js": synced_js,
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["passed"] is True


def test_sandbox_ro_cache_env_and_network_subnet_overlap_fallback():
    from pathlib import Path
    from unittest.mock import MagicMock

    from docker.errors import APIError, NotFound

    from app.config import Settings
    from app.sandbox_runner import HardenedSandboxRunner

    dockerfile = (Path(__file__).resolve().parent.parent / "Dockerfile.sandbox").read_text(encoding="utf-8")
    assert "RUFF_CACHE_DIR=/tmp/.ruff_cache" in dockerfile
    assert 'PYTEST_ADDOPTS="-o cache_dir=/tmp/.pytest_cache"' in dockerfile
    assert "PYTHONDONTWRITEBYTECODE=1" in dockerfile

    runner = object.__new__(HardenedSandboxRunner)
    runner.settings = Settings(adlc_sandbox_network="adlc-222_adlc-sandbox-isolated")
    runner.client = MagicMock()
    runner.client.networks.get.side_effect = NotFound("network not found")
    runner.client.networks.create.side_effect = [
        APIError("invalid pool request: Pool overlaps with other one on this address space"),
        MagicMock(),
    ]

    net_name = runner.ensure_isolated_network()
    assert net_name == "adlc-222_adlc-sandbox-isolated"
    assert runner.client.networks.create.call_count == 2
    fallback_kwargs = runner.client.networks.create.call_args_list[1].kwargs
    assert fallback_kwargs["internal"] is True
    assert "ipam" not in fallback_kwargs
    assert fallback_kwargs["labels"]["adlc.ipam_fallback"] == "auto"


def test_cliproxy_gateway_url_normalization_headers_and_heterogeneous_recommendation(monkeypatch):
    from unittest.mock import MagicMock

    import httpx

    from app.config import Settings
    from app.maas_router import CLIProxyMaaSGateway, recommend_heterogeneous_roster

    # 1. Domain without /v1 is normalized automatically to https://gateway.example.com/v1
    cfg = Settings(
        adlc_llm_gateway="cliproxy",
        cliproxy_base_url="https://gateway.example.com",
        cliproxy_api_key="cpa-test-secret",
        nine_router_api_key="",
    )
    gw = CLIProxyMaaSGateway(cfg, retry_max_attempts=2, retry_base_delay_sec=0.0)
    assert gw.gateway_name == "cliproxy"
    assert gw.base_url == "https://gateway.example.com/v1"
    assert gw.route("dag_planning").gateway == "cliproxy"
    assert gw.route("dag_planning").mode == "live_cliproxy"

    # 2. Mocked /v1/models discovery captures X-CPA-VERSION and recommends 4 distinct families
    mock_models_resp = MagicMock()
    mock_models_resp.status_code = 200
    mock_models_resp.headers = {"x-cpa-version": "v8.1.0"}
    mock_models_resp.json.return_value = {
        "data": [
            {"id": "claude-sonnet-4-5"},
            {"id": "gemini-2.5-pro"},
            {"id": "gpt-5.2-codex"},
            {"id": "qwen3-coder-plus"},
            {"id": "gemini-2.5-flash"},
        ]
    }
    mock_comp_resp = MagicMock()
    mock_comp_resp.status_code = 200
    mock_comp_resp.headers = {"x-cpa-trace-id": "cpa-trace-9988"}
    mock_comp_resp.raise_for_status.return_value = None
    mock_comp_resp.json.return_value = {
        "choices": [{"message": {"content": "CLIProxy live OK"}}],
        "usage": {"prompt_tokens": 120, "completion_tokens": 30, "prompt_tokens_details": {"cached_tokens": 40}},
    }

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, headers=None):
            assert url == "https://gateway.example.com/v1/models"
            assert headers and headers["Authorization"] == "Bearer cpa-test-secret"
            return mock_models_resp

        def post(self, url, headers=None, json=None):
            assert url == "https://gateway.example.com/v1/chat/completions"
            return mock_comp_resp

    monkeypatch.setattr(httpx, "Client", FakeClient)

    probe = gw.probe_gateway()
    assert probe["ok"] is True
    assert probe["gateway"] == "cliproxy"
    assert probe["cpa_version"] == "v8.1.0"
    assert probe["discovered_models_count"] == 5

    disc = gw.discover_models()
    assert disc["gateway"] == "cliproxy"
    assert disc["cpa_version"] == "v8.1.0"
    rec = disc["recommended_heterogeneous_roster"]
    assert rec["anti_bias_ready"] is True
    assert rec["distinct_family_count"] == 4
    assert rec["roster"] == {
        "planner": "claude-sonnet-4-5",
        "secops": "gemini-2.5-pro",
        "arbitrator": "gpt-5.2-codex",
        "code_small": "qwen3-coder-plus",
    }

    comp = gw.complete_sync(role="planner", system_prompt="sys", user_prompt="hello", run_id="run-cpa-1")
    assert comp["mode"] == "live_cliproxy"
    assert comp["gateway"] == "cliproxy"
    assert comp["cpa_trace_id"] == "cpa-trace-9988"
    assert comp["cached_tokens"] == 40

    # 3. Direct helper test with bare model list
    rec2 = recommend_heterogeneous_roster(["claude-opus-4-6", "gemini-3-pro-preview", "o3-mini", "deepseek-chat"])
    assert rec2["anti_bias_ready"] is True
    assert rec2["distinct_family_count"] == 4

    # 3b. Real gateway.example.com catalog regression: ignore tab_* and *-image models, don't misclassify 'preview' as 'review'
    rec_live = recommend_heterogeneous_roster(
        [
            "tab_flash_lite_preview",
            "gpt-image-2.6",
            "gemini-3.1-flash-image",
            "gemini-4-hydrogen-high",
            "claude-sonnet-5-5",
            "gpt-6.2-sol",
            "gemini-3.1-flash-lite",
        ]
    )
    assert rec_live["anti_bias_ready"] is True
    assert rec_live["roster"] == {
        "planner": "claude-sonnet-5-5",
        "secops": "gemini-4-hydrogen-high",
        "arbitrator": "gpt-6.2-sol",
        "code_small": "gemini-3.1-flash-lite",
    }
    assert rec_live["families"] == {
        "planner": "anthropic",
        "secops": "google",
        "arbitrator": "openai",
        "code_small": "google",
    }

    # 4. Backward compatibility: legacy nine_router_api_key falls back cleanly to 9router
    cfg_legacy = Settings(cliproxy_api_key="", nine_router_api_key="legacy-9r-key")
    gw_legacy = CLIProxyMaaSGateway(cfg_legacy)
    assert gw_legacy.gateway_name == "9router"
    assert gw_legacy.route("dag_planning").mode == "live_9router"



