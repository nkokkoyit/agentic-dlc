"""ADLC 2.5 - 3.0 Self-Crystallizing Zero-Trust Software Factory Verification Suite.

Covers all 4 phases:
  - Phase 1 (ADLC 2.5): Single-Engine PostgreSQL 16 Hybrid Vector+FTS+Real RLS & Externalized Harness State
  - Phase 2 (ADLC 2.6): 0-Token Diff-Scoped Mutation Gate & 0-Token Reverse-Spec Git Archaeology
  - Phase 3 (ADLC 2.8): Tiered Evidence-Only Arbitration Court (Anti-Troll Gate, Survival Matrix & Move 37 Synth)
  - Phase 4 (ADLC 3.0): Progressive 3-Tier Rule Crystallizer, Dual-Axis Decay & Topology-First HITL
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

os.environ.setdefault("ADLC_LAZY_INIT", "1")

import pytest
from fastapi.testclient import TestClient

from app.archaeology import scan_git_repository_archaeology
from app.config import Settings
from app.main_orchestrator import create_app
from app.memory import PostgresVectorGotchaStore, RelationalAuditGraphStore
from app.rule_crystallizer import evaluate_dual_axis_decay

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_settings() -> Settings:
    return Settings(
        _env_file=None,
        policy_path=str(REPO_ROOT / "policies" / "adlc_policy.yaml"),
        adlc_worker_api_key="wk-v30-test",
        adlc_verifier_api_key="vf-v30-test",
        adlc_admin_api_key="ad-v30-test",
        adlc_vector_backend="postgres",
        cliproxy_api_key="",
    )


class _MemBus:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def ping(self) -> bool:
        return True

    def get_config_summary(self) -> dict[str, Any]:
        return {"appendonly": "yes", "maxmemory_policy": "noeviction"}

    def publish_event(self, **kwargs: Any) -> str:
        self.events.append(kwargs)
        return f"ev-{len(self.events)}"


class _MemVec:
    def heartbeat(self) -> int:
        return 1

    def count(self) -> int:
        return 2

    def upsert_gotcha(self, **kwargs: Any) -> None:
        pass


class _MemSandbox:
    def ping_proxy(self) -> bool:
        return True

    def count_active_sandboxes(self) -> int:
        return 0


class _MemMaaS:
    gateway_name = "cliproxy"

    def probe_gateway(self) -> dict[str, Any]:
        return {"ok": True, "api_key_configured": False}

    def verify_heterogeneity(self) -> dict[str, Any]:
        return {"anti_bias_ready": True}


class _MemDB:
    def __init__(self) -> None:
        self.runs: dict[str, dict[str, Any]] = {}
        self.arch_signals: dict[str, list[dict[str, Any]]] = {}
        self.arch_edges: dict[str, list[dict[str, Any]]] = {}
        self.arch_errors: dict[str, list[dict[str, Any]]] = {}
        self.mutation_runs: dict[str, dict[str, Any]] = {}
        self.arb_sessions: dict[str, dict[str, Any]] = {}
        self.rules: dict[str, dict[str, Any]] = {}
        self.approvals: dict[str, dict[str, Any]] = {}

    def ping(self) -> bool:
        return True

    def create_run(self, **kwargs: Any) -> None:
        self.runs[kwargs["run_id"]] = {
            **kwargs,
            "status": "RUNNING",
            "project_id": "default",
            "invariants": [],
            "allowed_paths": [],
        }

    def set_run_harness_state(
        self, *, run_id: str, project_id: str, invariants: list[str], allowed_paths: list[str]
    ) -> dict[str, Any]:
        cur = self.runs.setdefault(run_id, {"run_id": run_id, "goal_description": "", "status": "RUNNING"})
        cur["project_id"] = project_id
        cur["invariants"] = invariants
        cur["allowed_paths"] = allowed_paths
        return {"run_id": run_id, "project_id": project_id, "invariants": invariants, "allowed_paths": allowed_paths}

    def get_run_harness_state(self, run_id: str) -> dict[str, Any] | None:
        return self.runs.get(run_id)

    def save_archaeology_scan(
        self, *, project_id: str, signals: list[dict[str, Any]], implicit_edges: list[dict[str, Any]]
    ) -> dict[str, int]:
        self.arch_signals[project_id] = signals
        self.arch_edges[project_id] = implicit_edges
        return {"signals_saved": len(signals), "implicit_edges_saved": len(implicit_edges)}

    def record_prod_error_binding(
        self, *, project_id: str, file_path: str, error_signature: str, occurrences_90d: int
    ) -> int:
        lst = self.arch_errors.setdefault(project_id, [])
        lst.append({"file_path": file_path, "error_signature": error_signature, "occurrences_90d": occurrences_90d})
        return len(lst)

    def get_project_archaeology(self, project_id: str) -> dict[str, Any]:
        return {
            "signals": self.arch_signals.get(project_id, []),
            "implicit_edges": self.arch_edges.get(project_id, []),
            "prod_errors": self.arch_errors.get(project_id, []),
        }

    def record_mutation_gate_run(
        self, *, mutation_run_id: str, project_id: str, run_id: str | None, result: dict[str, Any]
    ) -> str:
        self.mutation_runs[mutation_run_id] = {"project_id": project_id, "run_id": run_id, **result}
        return mutation_run_id

    def record_arbitration_session(
        self, *, session_id: str, project_id: str, run_id: str | None, report: dict[str, Any]
    ) -> str:
        self.arb_sessions[session_id] = {"project_id": project_id, "run_id": run_id, **report}
        return session_id

    def upsert_crystallized_rule(self, **kwargs: Any) -> dict[str, Any]:
        rid = kwargs["rule_id"]
        self.rules[rid] = {
            **kwargs,
            "tp_count": 0,
            "fp_count": 0,
            "decay_weight": 1.0,
            "last_triggered_at": datetime.now(UTC),
        }
        return {"rule_id": rid, "status": kwargs["status"], "rule_sha256": kwargs["rule_sha256"]}

    def list_crystallized_rules(
        self, *, project_id: str | None = None, statuses: tuple[str, ...] | None = None
    ) -> list[dict[str, Any]]:
        out = list(self.rules.values())
        if project_id:
            out = [r for r in out if r["project_id"] == project_id or r["tier"] in ("stack_domain", "global_dna")]
        if statuses:
            out = [r for r in out if r["status"] in statuses]
        return out

    def promote_crystallized_rule(
        self, *, rule_id: str, target_status: str, approved_by: str, target_tier: str | None = None
    ) -> dict[str, Any] | None:
        r = self.rules.get(rule_id)
        if not r:
            return None
        r["status"] = target_status
        r["approved_by"] = approved_by
        if target_tier:
            r["tier"] = target_tier
        return {"rule_id": rule_id, "tier": r["tier"], "status": r["status"], "approved_by": approved_by}

    def record_rule_execution(
        self, *, rule_id: str, run_id: str | None, verdict: str, waive_reason: str = "", exec_ms: int = 0
    ) -> dict[str, Any]:
        r = self.rules[rule_id]
        if verdict in ("HIT_BLOCKED", "HIT_SHADOW"):
            r["tp_count"] += 1
            r["last_triggered_at"] = datetime.now(UTC)
        elif verdict == "HIT_WAIVED_FP":
            r["fp_count"] += 1
        return {"rule_id": rule_id, "status": r["status"], "tp_count": r["tp_count"], "fp_count": r["fp_count"]}

    def run_crystallized_rules_decay(
        self, *, min_precision: float = 0.85, min_precision_samples: int = 5, stale_days_threshold: int = 180
    ) -> dict[str, Any]:
        transitions = []
        for rid, r in self.rules.items():
            ev = evaluate_dual_axis_decay(
                status=r["status"],
                tp_count=r["tp_count"],
                fp_count=r["fp_count"],
                last_triggered_at=r["last_triggered_at"],
                min_precision=min_precision,
                min_precision_samples=min_precision_samples,
                stale_days_threshold=stale_days_threshold,
            )
            r["status"] = ev["new_status"]
            r["decay_weight"] = ev["decay_weight"]
            if ev["changed"]:
                transitions.append({"rule_id": rid, **ev})
        return {"scanned_count": len(self.rules), "transitions_count": len(transitions), "transitions": transitions}

    def get_human_approval(self, approval_id: str) -> dict[str, Any] | None:
        return self.approvals.get(approval_id)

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
        row = self.approvals.get(approval_id)
        if not row:
            return "NOT_FOUND", None
        row["status"] = decision
        row["approver_id"] = approver_id
        row["decision_rationale"] = rationale
        return "OK", row


def _make_client() -> tuple[TestClient, _MemDB]:
    db = _MemDB()
    app = create_app(
        settings=_make_settings(),
        bus=_MemBus(),
        vector_store=_MemVec(),
        db_store=db,
        maas_router=_MemMaaS(),  # type: ignore[arg-type]
        sandbox_runner=_MemSandbox(),
        run_startup_hooks=False,
    )
    return TestClient(app), db


def test_phase1_externalized_harness_state_and_single_engine_defaults() -> None:
    """ADLC 2.5: Default backend is single-engine postgres, version 3.0.0, and Externalized Harness State persists."""
    client, _ = _make_client()
    wk = {"Authorization": "Bearer wk-v30-test"}
    vf = {"Authorization": "Bearer vf-v30-test"}

    livez = client.get("/livez").json()
    assert livez["version"] == "3.0.0"
    assert livez["vector_backend"] == "postgres"

    client.post("/runs", headers=wk, json={"run_id": "run-h30", "goal_description": "Upgrade auth"})
    r_put = client.put(
        "/runs/run-h30/harness-state",
        headers=wk,
        json={
            "project_id": "proj_hsk",
            "invariants": ["Zero raw transcript stored (ND 13)", "Preserve APP_VERSION=1.0.0"],
            "allowed_paths": ["src/server/auth.py", "tests/test_auth.py"],
        },
    )
    assert r_put.status_code == 200
    r_get = client.get("/runs/run-h30/harness-state", headers=vf).json()
    assert r_get["project_id"] == "proj_hsk"
    assert len(r_get["invariants"]) == 2
    assert "src/server/auth.py" in r_get["allowed_paths"]


def test_phase2_lightweight_mutation_gate_catches_reward_hacking_and_passes_strict_tests() -> None:
    """ADLC 2.6: 0-token diff-scoped AST Mutation Gate blocks shallow tests and passes strict boundary tests."""
    client, _ = _make_client()
    vf = {"Authorization": "Bearer vf-v30-test"}

    source = """
def calculate_discount(amount: int, is_vip: bool) -> int:
    if amount < 0:
        raise ValueError("negative amount")
    if amount >= 1000 and is_vip:
        return int(amount * 0.8)
    return amount
"""
    # Shallow / reward-hacked test: calls function without checking boundary 1000, VIP logic, or negative guard!
    shallow_test = """
from billing import calculate_discount

def test_shallow():
    calculate_discount(500, False)
"""
    r_block = client.post(
        "/verify/mutation-gate",
        headers=vf,
        json={
            "project_id": "proj_pay",
            "target_file_path": "billing.py",
            "source_code": source,
            "test_file_path": "test_billing.py",
            "test_code": shallow_test,
            "critical_lines": [3, 4],
            "max_mutants": 10,
            "min_score": 0.80,
        },
    )
    assert r_block.status_code == 200
    d_block = r_block.json()
    assert d_block["passed"] is False
    assert d_block["verdict"] in ("BLOCKED_CRITICAL_SURVIVOR", "BLOCKED_LOW_SCORE")
    assert d_block["survived_count"] >= 3
    assert d_block["llm_tokens_used"] == 0
    assert d_block["exec_ms"] < 10000

    # Strict test: covers negative guard, exact boundary 1000, VIP logic, and return value
    strict_test = """
import pytest
from billing import calculate_discount

def test_strict():
    with pytest.raises(ValueError):
        calculate_discount(-1, False)
    assert calculate_discount(0, False) == 0
    assert calculate_discount(999, True) == 999
    assert calculate_discount(1000, True) == 800
    assert calculate_discount(1000, False) == 1000
"""
    r_pass = client.post(
        "/verify/mutation-gate",
        headers=vf,
        json={
            "project_id": "proj_pay",
            "target_file_path": "billing.py",
            "source_code": source,
            "test_file_path": "test_billing.py",
            "test_code": strict_test,
            "critical_lines": [3, 4],
            "max_mutants": 10,
            "min_score": 0.80,
        },
    )
    assert r_pass.status_code == 200
    d_pass = r_pass.json()
    assert d_pass["passed"] is True
    assert d_pass["verdict"] == "PASS"
    assert d_pass["mutation_score"] >= 0.80
    assert d_pass["llm_tokens_used"] == 0


def test_phase2_reverse_spec_archaeology_filters_bulk_commits_and_builds_compact_dossier() -> None:
    """ADLC 2.6: 0-token Git Forensics skips bulk commits, finds implicit co-change, redacts PII & caps dossier."""
    client, _ = _make_client()
    wk = {"Authorization": "Bearer wk-v30-test"}
    vf = {"Authorization": "Bearer vf-v30-test"}

    bulk_files = "\n".join(f"1\t1\tbulk/file_{i}.py" for i in range(20))
    raw_log = f"""ADLC_COMMIT|aaaa111111|2026-12-01T10:00:00Z|fix: prevent duplicate charge for user 0912345678
5\t2\tsrc/pay.py
3\t1\tsrc/ledger_worker.py
ADLC_COMMIT|bbbb222222|2026-12-02T10:00:00Z|revert: rollback broken retry on pay timeout
2\t2\tsrc/pay.py
1\t1\tsrc/ledger_worker.py
ADLC_COMMIT|cccc333333|2026-12-03T10:00:00Z|hotfix: revert race condition in pay settlement
4\t1\tsrc/pay.py
2\t1\tsrc/ledger_worker.py
ADLC_COMMIT|dddd444444|2026-12-04T10:00:00Z|chore: bulk reformat 20 files
{bulk_files}
"""
    r_scan = client.post(
        "/archaeology/scan",
        headers=wk,
        json={"project_id": "proj_brownfield", "raw_git_log": raw_log, "max_files_per_commit": 15},
    )
    assert r_scan.status_code == 200
    d_scan = r_scan.json()
    assert d_scan["skipped_bulk_commits"] == 1
    assert d_scan["llm_tokens_used"] == 0
    pay_sig = next(s for s in d_scan["signals"] if s["file_path"] == "src/pay.py")
    assert pay_sig["fragility_level"] == "HIGH_FRAGILITY"
    assert pay_sig["revert_count"] == 2
    assert "0912345678" not in str(pay_sig["historical_notes"])
    assert len(d_scan["implicit_edges"]) == 1
    assert d_scan["implicit_edges"][0]["co_change_ratio"] == 1.0

    # Ingest PII-tainted runtime error -> redacted automatically
    r_err = client.post(
        "/archaeology/runtime-errors",
        headers=wk,
        json={
            "project_id": "proj_brownfield",
            "file_path": "src/pay.py",
            "error_signature": "OptimisticLockError for email alice@example.com",
            "occurrences_90d": 14,
        },
    )
    assert r_err.status_code == 200
    assert "alice@example.com" not in r_err.json()["error_signature"]

    # Build Pre-Flight Dossier (< 300 tokens)
    r_dos = client.post(
        "/archaeology/dossier",
        headers=vf,
        json={"project_id": "proj_brownfield", "target_files": ["src/pay.py"]},
    )
    assert r_dos.status_code == 200
    dos = r_dos.json()
    assert dos["estimated_tokens"] < 300
    assert "src/pay.py" in dos["high_fragility_files"]
    assert any("src/ledger_worker.py" in h for h in dos["hidden_blast_radius"])
    assert dos["runtime_hazards_count"] == 1

    # Also smoke-test live git forensics on this real adlc-2.1 repository
    live_repo = scan_git_repository_archaeology(str(REPO_ROOT), max_commits=20)
    assert live_repo["commits_scanned"] >= 1
    assert live_repo["llm_tokens_used"] == 0


def test_phase3_evidence_only_arbitration_anti_troll_matrix_and_move37_synth() -> None:
    """ADLC 2.8: Evidence Court enforces Anti-Troll checks, eliminates buggy patch, harvests regression tests."""
    client, _ = _make_client()
    wk = {"Authorization": "Bearer wk-v30-test"}

    base_test = "from tax import calc_tax\ndef test_base(): assert calc_tax(100) == 10\n"
    # Patch A (Anthropic): forgets negative-input guard
    patch_a = "def calc_tax(x: int) -> int:\n    return x // 10\n"
    # Patch B (Google): handles negative-input guard properly
    patch_b = "def calc_tax(x: int) -> int:\n    if x < 0: raise ValueError('neg')\n    return x // 10\n"

    # Attack 1 (Valid kill by Google against Anthropic): passes on B, fails on A
    valid_attack = (
        "import pytest\nfrom tax import calc_tax\n"
        "def test_neg_guard():\n    with pytest.raises(ValueError):\n        calc_tax(-50)\n"
    )
    # Attack 2 (Troll attack accessing private attribute `._internal`): must be rejected by Anti-Troll Gate
    troll_private = "import tax\ndef test_troll():\n    assert tax._secret == 1\n"
    # Attack 3 (Self-inconsistent attack by Anthropic against Google that fails Anthropic's own patch): rejected
    troll_inconsistent = "from tax import calc_tax\ndef test_absurd():\n    assert calc_tax(100) == 999\n"

    r_arb = client.post(
        "/arbitration/evaluate",
        headers=wk,
        json={
            "project_id": "proj_tax",
            "autonomy_tier": "tier_3",
            "context_payload": "Implement calc_tax with negative guard",
            "existing_test_file": "test_base.py",
            "existing_test_code": base_test,
            "proposals": [
                {"author_family": "anthropic", "target_file": "tax.py", "patched_source": patch_a},
                {"author_family": "google", "target_file": "tax.py", "patched_source": patch_b},
            ],
            "attacks": [
                {"author_family": "google", "target_family": "anthropic", "test_code": valid_attack},
                {"author_family": "anthropic", "target_family": "google", "test_code": troll_private},
                {"author_family": "anthropic", "target_family": "google", "test_code": troll_inconsistent},
            ],
        },
    )
    assert r_arb.status_code == 200
    d = r_arb.json()
    assert d["protocol_mode"] == "blind_triad_matrix"
    assert d["status"] == "CONVERGED"
    assert d["winner_family"] == "google"
    assert d["regression_tests_harvested"] == 1
    assert len(d["rejected_attacks"]) == 2
    assert d["survival_matrix"]["google"]["survived"] is True
    assert d["survival_matrix"]["anthropic"]["survived"] is False


def test_phase4_rule_crystallizer_dual_axis_decay_and_topology_hitl() -> None:
    """ADLC 3.0: 3-layer 0-token Rule Crystallizer, Precision/Staleness Decay, Topology HITL & Rubber-Stamp telemetry."""
    client, db = _make_client()
    wk = {"Authorization": "Bearer wk-v30-test"}
    ad = {"Authorization": "Bearer ad-v30-test"}
    vf = {"Authorization": "Bearer vf-v30-test"}

    # 1. Crystallize PYTHON_AST_GUARD rule blocking bare `except: pass` (swallowing exceptions)
    r_crys = client.post(
        "/rules/crystallize",
        headers=wk,
        json={
            "rule_id": "RULE-NO-EXCEPT-PASS",
            "project_id": "proj_hsk",
            "engine": "PYTHON_AST_GUARD",
            "rule_payload": "EXCEPT_PASS",
            "buggy_code": "try:\n    do_work()\nexcept Exception:\n    pass\n",
            "fixed_code": "try:\n    do_work()\nexcept ValueError as e:\n    raise RuntimeError(e)\n",
            "baseline_repo_files": {
                "a.py": "def f(): return 1\n",
                "b.py": "def g(): return 2\n",
            },
        },
    )
    assert r_crys.status_code == 200
    c_data = r_crys.json()
    assert c_data["status"] == "SHADOW"
    assert c_data["verification"]["passed"] is True
    assert c_data["verification"]["baseline_fp_rate"] == 0.0

    # Promote SHADOW -> ACTIVE (requires human_admin)
    assert client.post(
        "/rules/RULE-NO-EXCEPT-PASS/promote",
        headers=wk,
        json={"target_status": "ACTIVE", "approved_by": "worker"},
    ).status_code == 403

    r_prom = client.post(
        "/rules/RULE-NO-EXCEPT-PASS/promote",
        headers=ad,
        json={"target_status": "ACTIVE", "approved_by": "tech_lead", "target_tier": "global_dna"},
    )
    assert r_prom.status_code == 200
    assert r_prom.json()["status"] == "ACTIVE"
    assert r_prom.json()["tier"] == "global_dna"

    # Simulate noisy rule: 3 TPs + 2 FPs -> precision = 0.60 < 0.85 -> Dual-Axis Decay DEMOTES it!
    for _ in range(3):
        client.post("/rules/RULE-NO-EXCEPT-PASS/execution", headers=wk, json={"verdict": "HIT_BLOCKED"})
    for _ in range(2):
        client.post(
            "/rules/RULE-NO-EXCEPT-PASS/execution",
            headers=wk,
            json={"verdict": "HIT_WAIVED_FP", "waive_reason": "intentional fallback"},
        )

    r_dec = client.post("/rules/decay", headers=ad, json={"min_precision": 0.85, "min_precision_samples": 5})
    assert r_dec.status_code == 200
    assert r_dec.json()["transitions_count"] == 1
    assert r_dec.json()["transitions"][0]["new_status"] == "DEMOTED"

    # Staleness decay unit check (> 180 days idle -> ARCHIVED)
    stale_ev = evaluate_dual_axis_decay(
        status="ACTIVE",
        tp_count=10,
        fp_count=0,
        last_triggered_at=datetime.now(UTC) - timedelta(days=190),
    )
    assert stale_ev["new_status"] == "ARCHIVED"

    # 2. Topology-First HITL & Non-blocking Rubber-Stamp Advisory Telemetry
    db.approvals["hitl-topo-1"] = {
        "approval_id": "hitl-topo-1",
        "run_id": "run-h30",
        "approval_type": "tier3_decision",
        "domain_key": "payment_migration",
        "status": "PENDING",
        "diff_sha256": "abc123",
        "summary": "Add ledger constraint",
        "payload_json": {"blast_radius": {"affected_nodes": 18}, "mutation_verdict": "PASS"},
        "created_at": datetime.now(UTC),
    }
    r_topo = client.get("/hitl/hitl-topo-1/topology", headers=vf)
    assert r_topo.status_code == 200
    topo = r_topo.json()
    assert len(topo["proof_of_understanding_questions"]) == 3
    assert topo["impact_topology"]["mutation_verdict"] == "PASS"

    # Immediate approve (<5s) -> still APPROVED (non-blocking) with advisory rubber_stamp_warning=True
    r_res = client.post(
        "/hitl/hitl-topo-1/resolve",
        headers=ad,
        json={"decision": "APPROVED", "approver_id": "lead_1", "rationale": "LGTM", "expected_diff_sha256": "abc123"},
    )
    assert r_res.status_code == 200
    tel = r_res.json()["side_effects"]["review_telemetry"]
    assert tel["advisory_only"] is True
    assert tel["rubber_stamp_warning"] is True


def test_phase1_live_postgres16_hybrid_search_acid_and_real_rls() -> None:
    """Live PostgreSQL 16 verification: Hybrid Vector+tsvector Search, ACID write, and real NOBYPASSRLS isolation."""
    pg_uri = os.environ.get("ADLC_TEST_PG_URI", "").strip()
    if not pg_uri:
        pytest.skip("ADLC_TEST_PG_URI not set; skipping live PostgreSQL 16 Single-Engine RLS test")

    db = RelationalAuditGraphStore(pg_uri)
    db.ensure_v22_schema()
    vec = PostgresVectorGotchaStore(pg_uri, rls_role="adlc_app")

    # Seed project_local gotcha for proj_alpha and global_dna gotcha
    vec.upsert_gotcha(
        gotcha_id="PG-ALPHA-SECRET",
        title="Alpha Ledger Guard",
        content="Only proj_alpha uses custom_alpha_ledger_v9 table with OptimisticLockError.",
        tier="project_local",
        project_id="proj_alpha",
        reason="Alpha internal invariant",
    )
    vec.upsert_gotcha(
        gotcha_id="PG-GLOBAL-SQL",
        title="PostgreSQL FK Downgrade Order",
        content="Always drop child tables before parent users table to avoid DependentObjectsStillExist.",
        tier="global_dna",
        project_id="global",
        reason="PostgreSQL transactional DDL rule",
    )

    # ACID single-transaction write of gotcha_knowledge + gotcha_effectiveness
    ev_id = vec.upsert_gotcha_with_outcome_acid(
        gotcha_id="PG-ACID-TEST",
        title="ACID Test Rule",
        content="Verified single transaction write in Postgres 16.",
        project_id="proj_alpha",
        run_id="run-pg-acid",
        outcome="PREVENTED",
    )
    assert ev_id > 0

    # Query as proj_beta under real PostgreSQL RLS (SET LOCAL ROLE adlc_app): MUST NOT see PG-ALPHA-SECRET!
    beta_res = vec.query("OptimisticLockError custom_alpha_ledger_v9 DependentObjectsStillExist", top_k=10, project_id="proj_beta")
    beta_ids = {r["gotcha_id"] for r in beta_res}
    assert "PG-ALPHA-SECRET" not in beta_ids
    assert "PG-GLOBAL-SQL" in beta_ids
    assert all(r["metadata"]["rls_enforced"] is True for r in beta_res)

    # Query as proj_alpha under real PostgreSQL RLS: MUST see PG-ALPHA-SECRET via Hybrid Vector + FTS!
    alpha_res = vec.query("OptimisticLockError custom_alpha_ledger_v9", top_k=5, project_id="proj_alpha")
    alpha_ids = {r["gotcha_id"] for r in alpha_res}
    assert "PG-ALPHA-SECRET" in alpha_ids
    top_alpha = next(r for r in alpha_res if r["gotcha_id"] == "PG-ALPHA-SECRET")
    assert top_alpha["metadata"]["rls_enforced"] is True
    assert top_alpha["fts_score"] > 0.0
