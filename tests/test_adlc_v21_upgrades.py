"""
ADLC 2.1 Upgrade & Security Hardening Verification Suite.
Verifies all 5 bug fixes + all DannyMac180/skills integrations against the live Docker cluster:
  - R7 Scoped Gotchas (domain + min_similarity + /memory/gotchas/audit)
  - Round-1 Low-Margin Protection (PENDING_ROUND_2 instead of premature finalization)
  - Expired Autonomy Grant Enforcement on read + Promotion after Ceiling Solved
  - Move 37 Challenger + Direct-Move Trap Calibration + Assumption Ledger in DB
  - DAG Nested Path Overlap Prevention + excluded_paths + Custom HSK DAG + ÷30 Triage
  - Circuit Breaker -> IMPOSSIBLE.md Ceiling Registry auto-log & solve flow
  - R3 Prompt-Cache Prefix Guard + Lightweight Supervisor Gate (0-token skip on read-only)
  - Security: LLM Input PII Redaction, Sibling-Prefix Path Traversal Block, Smoke Console 0 innerHTML XSS
"""

import uuid

import httpx
import pytest

BASE_URL = "http://127.0.0.1:18080"


@pytest.fixture(scope="module")
def client() -> httpx.Client:
    with httpx.Client(base_url=BASE_URL, timeout=60.0) as c:
        yield c


def test_v21_r7_scoped_gotchas_block_cross_domain_noise(client: httpx.Client):
    # Ensure global XSS gotcha exists
    r_up = client.post(
        "/memory/gotchas",
        json={
            "gotcha_id": "GOTCHA-XSS-CV",
            "title": "Untrusted HTML Input XSS Sanitization",
            "content": "Sanitize untrusted learner or candidate text before HTML rendering to prevent XSS.",
            "category": "security_xss",
            "severity": "critical",
            "source_run": "ats_pdca",
            "scope_domains": "global",
            "reason": "Prevent stored/DOM XSS across all web apps",
            "exception": "Static trusted templates only",
        },
    )
    assert r_up.status_code == 200

    # Query with domain="hsk" -> should recall GOTCHA-19 & GOTCHA-XSS-CV, NOT GOTCHA-04 (scoped to ats,pdf)
    q = client.post(
        "/memory/gotchas/query",
        json={
            "query": "WebApp hoc vien PII SDT Email Nghi dinh 13/2023 HTML card XSS Untrusted Input",
            "top_k": 3,
            "domain": "hsk",
        },
    )
    assert q.status_code == 200
    ids = [item["gotcha_id"] for item in q.json()["results"]]
    assert "GOTCHA-04" not in ids, f"ATS PDF gotcha should not leak into HSK domain: {ids}"
    assert "GOTCHA-19" in ids
    assert "GOTCHA-XSS-CV" in ids

    # Add an unscoped legacy rule with absolute wording -> /memory/gotchas/audit must flag it (R7)
    bad_id = f"GOTCHA-BAD-{uuid.uuid4().hex[:5]}"
    client.post(
        "/memory/gotchas",
        json={
            "gotcha_id": bad_id,
            "title": "Old absolute rule",
            "content": "NEVER use sync calls anywhere in any service.",
            "scope_domains": "",
            "reason": "",
        },
    )
    audit = client.get("/memory/gotchas/audit")
    assert audit.status_code == 200
    flagged_ids = [f["gotcha_id"] for f in audit.json()["findings"]]
    assert bad_id in flagged_ids


def test_v21_round1_low_margin_requires_round2_not_premature_win(client: httpx.Client):
    run_id = f"v21-r1-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": run_id, "goal_description": "Round-1 tie protection"})
    resp = client.post(
        "/decision/evaluate",
        json={
            "run_id": run_id,
            "topic": "HSK Storage: SQLite WAL vs Postgres",
            "rounds_used": 1,
            "proposals": [
                {
                    "option_id": "sqlite_wal",
                    "agent_role": "techlead",
                    "model_id": "anthropic/claude-sonnet-4",
                    "summary": "SQLite WAL",
                    "sla_score": 8.0,
                    "cost_score": 4.0,
                    "security_risk": 2.0,
                    "reversibility": 8.0,
                },
                {
                    "option_id": "postgres",
                    "agent_role": "secops",
                    "model_id": "google/gemini-2.5-pro",
                    "summary": "PostgreSQL",
                    "sla_score": 7.9,
                    "cost_score": 4.0,
                    "security_risk": 2.0,
                    "reversibility": 8.0,
                },
            ],
        },
    )
    assert resp.status_code == 200
    dec = resp.json()
    assert dec["needs_followup_round"] is True
    assert dec["selected_option"] == "PENDING_ROUND_2"
    assert dec["escalated_to_human"] is False


def test_v21_move37_challenger_direct_move_trap_and_assumption_ledger(client: httpx.Client):
    run_id = f"v21-m37-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": run_id, "goal_description": "HSK Move 37 test"})
    resp = client.post(
        "/decision/evaluate",
        json={
            "run_id": run_id,
            "topic": "HSK Audio TTS Strategy",
            "domain_key": "hsk_audio",
            "category": "architecture_tradeoff",
            "task_type": "architecture_tradeoff",
            "blast_radius_nodes": 5,
            "proposals": [
                {
                    "option_id": "sync_cloud",
                    "agent_role": "techlead",
                    "model_id": "anthropic/claude-sonnet-4",
                    "summary": "Sync Cloud TTS",
                    "sla_score": 4.5,
                    "cost_score": 8.0,
                    "security_risk": 4.5,
                    "reversibility": 7.0,
                    "proposal_kind": "direct",
                },
                {
                    "option_id": "hybrid_cdn",
                    "agent_role": "secops",
                    "model_id": "google/gemini-2.5-pro",
                    "summary": "Hybrid CDN Cache",
                    "sla_score": 8.5,
                    "cost_score": 3.5,
                    "security_risk": 2.0,
                    "reversibility": 8.5,
                    "proposal_kind": "direct",
                },
                {
                    "option_id": "webspeech_edge_m37",
                    "agent_role": "move37_challenger",
                    "model_id": "openai/o3-mini",
                    "summary": "Browser WebSpeech + static bundled tones",
                    "sla_score": 9.4,
                    "cost_score": 0.5,
                    "security_risk": 0.8,
                    "reversibility": 9.5,
                    "proposal_kind": "move_37",
                    "broken_assumption": "Server must synthesize audio",
                    "cheap_test": "2h cross-browser zh-CN test",
                    "assumptions": ["HSK 1-6 vocabulary is finite"],
                    "considered_not_done": ["Live neural phoneme grading deferred"],
                },
            ],
        },
    )
    assert resp.status_code == 200
    dec = resp.json()
    assert dec["selected_option"] == "webspeech_edge_m37"
    assert dec["move37_applicable"] is True
    assert dec["move37_present"] is True
    assert dec["assumptions_ledger"]["assumptions"] == ["HSK 1-6 vocabulary is finite"]
    assert dec["assumptions_ledger"]["considered_not_done"] == ["Live neural phoneme grading deferred"]

    rec = client.get(f"/decision/records/{run_id}").json()["records"][0]
    assert len(rec["proposals_snapshot"]) == 3
    assert rec["assumptions_ledger"]["assumptions"] == ["HSK 1-6 vocabulary is finite"]

    # Direct-Move trap calibration: Tier 1 hotfix must NOT request Move 37
    rid_t1 = f"v21-t1-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": rid_t1, "goal_description": "Hotfix"})
    r_t1 = client.post(
        "/decision/evaluate",
        json={
            "run_id": rid_t1,
            "topic": "Fix off-by-one slice",
            "category": "hotfix_isolated",
            "blast_radius_nodes": 1,
            "proposals": [
                {
                    "option_id": "direct_fix",
                    "agent_role": "devpod",
                    "model_id": "qwen/qwen-2.5-coder-32b-instruct",
                    "summary": "Direct fix",
                    "sla_score": 9.0,
                    "cost_score": 1.0,
                    "security_risk": 1.0,
                    "reversibility": 10.0,
                }
            ],
        },
    ).json()
    assert r_t1["move37_applicable"] is False


def test_v21_dag_nested_ownership_and_custom_hsk_triage(client: httpx.Client):
    # Nested path collision in same wave MUST fail (400)
    bad = client.post(
        "/dag/plan",
        json={
            "goal": "HSK WebApp",
            "custom_nodes": [
                {
                    "task_id": "W2A",
                    "title": "Backend",
                    "assigned_role": "backend",
                    "model_tier": "code_small",
                    "owned_paths": ["src/server/"],
                    "depends_on": [],
                },
                {
                    "task_id": "W2B",
                    "title": "Data",
                    "assigned_role": "arch",
                    "model_tier": "planner",
                    "owned_paths": ["src/server/curriculum_data.py"],
                    "depends_on": [],
                },
            ],
        },
    )
    assert bad.status_code == 400

    # With excluded_paths it MUST succeed and include ÷30 triage + Step 0 harness
    good = client.post(
        "/dag/plan",
        json={
            "goal": "HSK WebApp",
            "domain": "hsk",
            "custom_nodes": [
                {
                    "task_id": "W1",
                    "title": "Contracts",
                    "assigned_role": "arch",
                    "model_tier": "planner",
                    "owned_paths": ["docs/", "src/server/curriculum_data.py"],
                    "depends_on": [],
                },
                {
                    "task_id": "W2A",
                    "title": "Backend",
                    "assigned_role": "backend",
                    "model_tier": "code_small",
                    "owned_paths": ["src/server/"],
                    "excluded_paths": ["src/server/curriculum_data.py"],
                    "depends_on": ["W1"],
                },
                {
                    "task_id": "W2B",
                    "title": "Frontend",
                    "assigned_role": "frontend",
                    "model_tier": "code_small",
                    "owned_paths": ["src/web/"],
                    "depends_on": ["W1"],
                },
            ],
        },
    )
    assert good.status_code == 200
    data = good.json()
    assert data["use_swarm"] is True
    assert "real_constraints" in data["constraint_triage"]
    assert "verification_constraints" in data["constraint_triage"]
    assert len(data["verification_harness_step0"]) >= 3


def test_v21_ceiling_registry_and_autonomy_promotion(client: httpx.Client):
    run_id = f"v21-ceil-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": run_id, "goal_description": "Ceiling test"})
    loop_res = client.post(
        "/sandbox/loop",
        json={
            "run_id": run_id,
            "files": {"test_fail.py": "def test_x(): assert False\n"},
            "command": ["pytest", "-q", "test_fail.py"],
            "max_retries": 3,
            "timeout_sec": 10,
        },
    ).json()
    assert loop_res["final_status"] == "ESCALATED"

    c_list = client.get("/ceilings", params={"run_id": run_id}).json()["ceilings"]
    assert len(c_list) == 1
    cid = c_list[0]["ceiling_id"]
    assert c_list[0]["status"] == "OPEN"

    # Solve ceiling & promote demoted autonomy domain
    dom = f"v21_dom_{uuid.uuid4().hex[:6]}"
    client.post("/autonomy/record", json={"domain_key": dom, "model_version": "m1", "human_override": False})
    dem = client.post("/autonomy/record", json={"domain_key": dom, "model_version": "m2", "human_override": False}).json()
    assert dem["current_tier"] == "tier_3"

    solved = client.post(
        f"/ceilings/{cid}/solve",
        json={"solved_by_model": "m2", "resolution_note": "Passed with stricter spec"},
    )
    assert solved.status_code == 200
    assert solved.json()["status"] == "SOLVED"

    prom = client.post(
        "/autonomy/promote",
        json={"domain_key": dom, "model_version": "m2", "evidence": f"ceiling:{cid}:SOLVED"},
    )
    assert prom.status_code == 200
    assert prom.json()["current_tier"] == "tier_2"


def test_v21_security_fixes_and_cache_supervisor(client: httpx.Client):
    # 1. Sibling-prefix path traversal MUST be rejected
    rid = f"v21_sec_{uuid.uuid4().hex[:6]}"
    trav = client.post(
        "/sandbox/exec",
        json={
            "run_id": rid,
            "files": {f"../{rid}_evil/pwn.txt": "bad"},
            "command": ["python3", "-c", "print('no')"],
        },
    )
    assert trav.status_code == 400

    # 2. LLM input PII redaction + R3 Cache Prefix Guard
    client.post("/runs", json={"run_id": rid, "goal_description": "Security & Cache test"})
    m1 = client.post(
        "/maas/complete",
        json={
            "run_id": rid,
            "role": "code_small",
            "action_name": "pii_turn1",
            "system_prompt": "Stable prompt v1",
            "user_prompt": "User phone 0912345678 and key sk-1234567890abcdefghijklmnop",
        },
    ).json()
    assert m1["input_pii_redacted"] is True
    assert m1["cache_prefix_changed"] is False

    m2 = client.post(
        "/maas/complete",
        json={
            "run_id": rid,
            "role": "code_small",
            "action_name": "drift_turn2",
            "system_prompt": "Stable prompt v1 + timestamp 2026-12-04T23:30:00Z",
            "user_prompt": "Next turn",
        },
    ).json()
    assert m2["cache_prefix_changed"] is True

    # 3. Smoke Console HTML MUST NOT use unsafe innerHTML = renderTable(...)
    html = client.get("/").text
    assert ".innerHTML = renderTable(" not in html

    # 4. Lightweight Supervisor Gate (0 tokens when read-only; runs when changes present)
    skip = client.post(
        "/supervisor/review",
        json={"run_id": rid, "goal": "Inspect", "summary": "Read only", "has_changes": False, "tool_calls": 2},
    ).json()
    assert skip["skipped"] is True
    assert skip["tokens_in"] == 0

    active = client.post(
        "/supervisor/review",
        json={
            "run_id": rid,
            "goal": "Implement SRS",
            "summary": "Built SM-2 API",
            "has_changes": True,
            "tool_calls": 8,
            "diff_summary": "main.py (+80)",
        },
    ).json()
    assert active["skipped"] is False
    assert "goal_met" in active


def test_v211_pilot_hardening_fixes(client: httpx.Client):
    # 1. Supervisor review on same run_id MUST NOT trigger false-positive cache_prefix_changed on code_small worker
    rid = f"v211-fix-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": rid, "goal_description": "ADLC 2.1.1 pilot fixes"})
    client.post(
        "/supervisor/review",
        json={"run_id": rid, "goal": "Check wave", "summary": "Done", "has_changes": True, "tool_calls": 8},
    )
    m_after_sup = client.post(
        "/maas/complete",
        json={
            "run_id": rid,
            "role": "code_small",
            "action_name": "worker_turn1",
            "system_prompt": "Worker static prompt v1",
            "user_prompt": "Write code",
        },
    ).json()
    assert m_after_sup["cache_prefix_changed"] is False

    # 2. AST indexer supports JS/TS AND safely skips broken Python syntax (no HTTP 500)
    ast_res = client.post(
        "/memory/ast/index",
        json={
            "repo_name": f"v211-js-{uuid.uuid4().hex[:5]}",
            "files": {
                "src/web/app.js": "function helper() { return 1; }\nfunction renderExam() { return helper(); }\n",
                "src/broken.py": "def oops(:\n    pass\n",
            },
        },
    )
    assert ast_res.status_code == 200
    body = ast_res.json()
    assert body["nodes_indexed"] >= 3
    assert len(body["skipped_files"]) == 1
    assert body["skipped_files"][0]["file_path"] == "src/broken.py"

    # 3. Sandbox plain `pytest` finds `src/` automatically via ENV PYTHONPATH=.
    sbx = client.post(
        "/sandbox/exec",
        json={
            "run_id": rid,
            "workspace_mode": "ro",
            "files": {
                "src/__init__.py": "",
                "src/math_mod.py": "def add(a, b): return a + b\n",
                "tests/test_add.py": "from src.math_mod import add\ndef test_ok(): assert add(2, 3) == 5\n",
            },
            "command": ["pytest", "-q", "tests/test_add.py", "-o", "cache_dir=/tmp/pytest_cache"],
        },
    ).json()
    assert sbx["exit_code"] == 0, sbx["stdout_redacted"]

