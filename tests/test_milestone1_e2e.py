"""
Milestone 1 End-to-End Verification Suite for Agentic ADLC 2.0 (Local Docker Sandbox)
Covers:
  - Phase 0: Infra health, localhost-only bindings, Docker Socket Proxy least-privilege
  - Phase 1: Redis Streams + AOF/noeviction, ChromaDB Gotcha #04/#19 RAG recall, Postgres AST Blast Radius
  - Phase 2: Zero-Egress network block, runc hardening, SecOps strict :ro, Circuit Breaker (timeout + 0 orphans + max_retries=3), PII/Secret redaction
  - Phase 3 (Deterministic): Dynamic DAG shortcut vs ATS Swarm, OpenRouter MaaS heterogeneous routing & cost savings,
    4-Stage TeamDecisionEngine (ATS Sync vs Async debate + XAI, Policy-as-Code Hard Veto, Confidence Margin HITL,
    SWE-Debate empirical sandbox resolution, Earned/Expiring Autonomy auto-demotion), Prometheus /metrics
"""

import subprocess
import uuid

import httpx
import pytest

BASE_URL = "http://127.0.0.1:18080"


@pytest.fixture(scope="module")
def client() -> httpx.Client:
    with httpx.Client(base_url=BASE_URL, timeout=60.0) as c:
        yield c


# =============================================================================
# PHASE 0: Infrastructure Hardening & Smoke Checks
# =============================================================================
def test_phase0_cluster_health_and_config(client: httpx.Client):
    resp = client.get("/health")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["redis"]["ok"] is True
    assert data["redis"]["appendonly"] == "yes"
    assert data["redis"]["maxmemory_policy"] == "noeviction"
    assert data["chroma"]["ok"] is True
    assert data["chroma"]["gotchas_count"] >= 2
    assert data["postgres"]["ok"] is True
    assert data["docker_proxy"]["ok"] is True
    assert data["nine_router"]["ok"] is True
    assert data["nine_router"]["base_url"].endswith("/v1")
    assert data["maas_heterogeneity"]["gateway"] == "9router"
    assert data["maas_heterogeneity"]["anti_bias_ready"] is True
    assert data["maas_heterogeneity"]["distinct_family_count"] >= 3


def test_phase0_no_public_port_exposure():
    out = subprocess.check_output(
        ["docker", "compose", "-p", "adlc-sandbox", "ps", "--format", "{{.Name}} {{.Ports}}"],
        cwd="/home/antigravity/adlc-sandbox",
        text=True,
    )
    for line in out.strip().splitlines():
        assert "0.0.0.0:" not in line, f"Public port exposure detected: {line}"
        assert "[::]:" not in line, f"Public IPv6 port exposure detected: {line}"


# =============================================================================
# PHASE 1: 3-Tier Memory Fabric & Event Bus
# =============================================================================
def test_tc1_1_redis_streams_consumer_group(client: httpx.Client):
    stream = f"adlc:test_stream:{uuid.uuid4().hex[:8]}"
    group = "test_workers"
    run_id = f"run-bus-{uuid.uuid4().hex[:6]}"

    for i in range(25):
        r = client.post(
            "/board/publish",
            json={
                "run_id": run_id,
                "actor": "ats_uploader",
                "event_type": "cv.uploaded",
                "payload": {"seq": i, "filename": f"cv_{i}.pdf"},
                "stream": stream,
            },
        )
        assert r.status_code == 200

    read_resp = client.post(
        "/board/read",
        json={"group": group, "consumer": "worker-1", "count": 50, "stream": stream, "ack": True},
    )
    assert read_resp.status_code == 200
    body = read_resp.json()
    assert len(body["items"]) == 25
    assert body["acked"] == 25
    assert [it["payload"]["seq"] for it in body["items"]] == list(range(25))


def test_tc1_2_chromadb_gotcha_rag_recall(client: httpx.Client):
    # Insert 15 unrelated noise gotchas to verify real semantic recall
    for i in range(15):
        r = client.post(
            "/memory/gotchas",
            json={
                "gotcha_id": f"GOTCHA-NOISE-{i:02d}",
                "title": f"Frontend CSS Flexbox Glitch {i}",
                "content": f"Safari button margin alignment issue number {i} in dark mode stylesheet.",
                "category": "ui_css",
                "severity": "low",
            },
        )
        assert r.status_code == 200

    # Query with ATS PDF upload + candidate PII scenario
    q1 = client.post(
        "/memory/gotchas/query",
        json={"query": "Upload file PDF CV scan 20MB co nguy co PDF Exploit va OOM", "top_k": 3},
    )
    assert q1.status_code == 200
    ids1 = [item["gotcha_id"] for item in q1.json()["results"]]
    assert "GOTCHA-04" in ids1, f"Expected GOTCHA-04 in top-3, got {ids1}"

    q2 = client.post(
        "/memory/gotchas/query",
        json={"query": "Du lieu PII ung vien SDT Email CCCD tuan thu Nghi dinh 13/2023", "top_k": 3},
    )
    assert q2.status_code == 200
    ids2 = [item["gotcha_id"] for item in q2.json()["results"]]
    assert "GOTCHA-19" in ids2, f"Expected GOTCHA-19 in top-3, got {ids2}"


def test_tc1_3_postgres_ast_graph_blast_radius(client: httpx.Client):
    sample_repo = {
        "parser/phone.py": "def parse_phone(raw: str) -> str:\n    return raw.strip()\n",
        "parser/resume.py": (
            "from parser.phone import parse_phone\n\n"
            "def parse_resume(text: str) -> dict:\n"
            "    return {'phone': parse_phone(text)}\n"
        ),
        "api/kanban.py": (
            "from parser.resume import parse_resume\n\n"
            "def ingest_cv(payload: str) -> dict:\n"
            "    return parse_resume(payload)\n"
        ),
        "api/health.py": "def ping() -> str:\n    return 'ok'\n",
    }
    idx = client.post("/memory/ast/index", json={"repo_name": "ats-smb", "files": sample_repo})
    assert idx.status_code == 200
    assert idx.json()["nodes_indexed"] >= 8
    assert idx.json()["edges_indexed"] >= 6

    br = client.get("/memory/ast/blast-radius", params={"repo_name": "ats-smb", "target_symbol": "parse_phone"})
    assert br.status_code == 200
    data = br.json()
    assert "parser/phone.py" in data["affected_files"]
    assert "parser/resume.py" in data["affected_files"]
    assert "api/kanban.py" in data["affected_files"]
    assert "api/health.py" not in data["affected_files"]


# =============================================================================
# PHASE 2: Hardened Sandbox, Zero-Egress, SecOps :ro, Circuit Breaker & PII
# =============================================================================
def test_tc2_1_zero_egress_network_blocked(client: httpx.Client):
    run_id = f"run-egress-{uuid.uuid4().hex[:6]}"
    script = (
        "import socket, urllib.request\n"
        "blocked_internet = False\n"
        "try:\n"
        "    urllib.request.urlopen('https://example.com', timeout=3)\n"
        "except Exception:\n"
        "    blocked_internet = True\n"
        "blocked_control = False\n"
        "try:\n"
        "    s = socket.create_connection(('172.28.0.2', 6379), timeout=2)\n"
        "    s.close()\n"
        "except Exception:\n"
        "    blocked_control = True\n"
        "print(f'INTERNET_BLOCKED={blocked_internet} CONTROL_BLOCKED={blocked_control}')\n"
        "assert blocked_internet and blocked_control\n"
    )
    resp = client.post(
        "/sandbox/exec",
        json={"run_id": run_id, "command": ["python3", "-c", script], "files": {"check.py": "pass"}},
    )
    assert resp.status_code == 200
    res = resp.json()
    assert res["exit_code"] == 0, res["stdout_redacted"]
    assert "INTERNET_BLOCKED=True CONTROL_BLOCKED=True" in res["stdout_redacted"]
    assert res["cleaned_up"] is True


def test_tc2_2_hardening_nonroot_and_readonly_rootfs(client: httpx.Client):
    run_id = f"run-harden-{uuid.uuid4().hex[:6]}"
    script = (
        "import os\n"
        "uid = os.getuid()\n"
        "assert uid == 1000, f'Expected uid 1000, got {uid}'\n"
        "ro_blocked = False\n"
        "try:\n"
        "    open('/escape_root.txt', 'w').write('bad')\n"
        "except OSError:\n"
        "    ro_blocked = True\n"
        "assert ro_blocked, 'Root filesystem should be read-only!'\n"
        "print('HARDENED_OK')\n"
    )
    resp = client.post(
        "/sandbox/exec",
        json={"run_id": run_id, "command": ["python3", "-c", script], "files": {"ok.txt": "hi"}},
    )
    assert resp.status_code == 200
    res = resp.json()
    assert res["exit_code"] == 0, res["stdout_redacted"]
    assert "HARDENED_OK" in res["stdout_redacted"]


def test_tc2_3_secops_strict_readonly_workspace(client: httpx.Client):
    run_id = f"run-secro-{uuid.uuid4().hex[:6]}"
    script = (
        "content = open('candidate_api.py').read()\n"
        "assert 'def get_candidate' in content\n"
        "write_blocked = False\n"
        "try:\n"
        "    open('candidate_api.py', 'a').write('\\n# tampered')\n"
        "except OSError:\n"
        "    write_blocked = True\n"
        "assert write_blocked, 'SecOps read-only workspace allowed write!'\n"
        "print('SECOPS_RO_OK')\n"
    )
    resp = client.post(
        "/sandbox/exec",
        json={
            "run_id": run_id,
            "workspace_mode": "ro",
            "actor": "secops_redteam",
            "files": {"candidate_api.py": "def get_candidate(): return {'phone': '0912***678'}\n"},
            "command": ["python3", "-c", script],
        },
    )
    assert resp.status_code == 200
    res = resp.json()
    assert res["exit_code"] == 0, res["stdout_redacted"]
    assert res["workspace_mode"] == "ro"
    assert "SECOPS_RO_OK" in res["stdout_redacted"]


def test_tc2_4_circuit_breaker_timeout_and_max_retries(client: httpx.Client):
    # (a) Infinite loop killed on timeout with 0 orphan containers left
    run_timeout = f"run-tmo-{uuid.uuid4().hex[:6]}"
    r_tmo = client.post(
        "/sandbox/exec",
        json={
            "run_id": run_timeout,
            "command": ["python3", "-c", "while True: pass"],
            "files": {"noop.txt": "1"},
            "timeout_sec": 2,
        },
    )
    assert r_tmo.status_code == 200
    d_tmo = r_tmo.json()
    assert d_tmo["timed_out"] is True
    assert d_tmo["cleaned_up"] is True

    # Confirm 0 orphan containers remain
    h = client.get("/health").json()
    assert h["docker_proxy"]["active_ephemeral_sandboxes"] == 0

    # (b) Persistent failing pytest stops cleanly at max_retries=3 -> ESCALATED
    run_retry = f"run-cb-{uuid.uuid4().hex[:6]}"
    r_loop = client.post(
        "/sandbox/loop",
        json={
            "run_id": run_retry,
            "files": {"test_always_fail.py": "def test_broken():\n    assert 1 == 2\n"},
            "command": ["pytest", "-q", "test_always_fail.py"],
            "max_retries": 3,
            "timeout_sec": 10,
        },
    )
    assert r_loop.status_code == 200
    d_loop = r_loop.json()
    assert d_loop["final_status"] == "ESCALATED"
    assert d_loop["attempts_used"] == 3
    assert all(a["cleaned_up"] for a in d_loop["attempts"])


def test_tc2_5_pii_and_secret_redaction(client: httpx.Client):
    run_id = f"run-pii-{uuid.uuid4().hex[:6]}"
    leaked_cmd = [
        "python3",
        "-c",
        "print('key=sk-1234567890abcdefghijklmnop phone=0912345678 cccd=001095012345 email=candidate@example.com')",
    ]
    resp = client.post(
        "/sandbox/exec",
        json={"run_id": run_id, "command": leaked_cmd, "files": {"x.txt": "1"}},
    )
    assert resp.status_code == 200
    out = resp.json()["stdout_redacted"]
    assert "sk-1234567890" not in out
    assert "0912345678" not in out
    assert "001095012345" not in out
    assert "candidate@example.com" not in out
    assert "[REDACTED_API_KEY]" in out
    assert "[REDACTED_PHONE]" in out
    assert "[REDACTED_CCCD]" in out
    assert "[REDACTED_EMAIL]" in out

    # Also verify overview phone masking helper
    m = client.post("/pii/mask-phone", params={"phone": "+84 (0) 912.345.678"})
    assert m.status_code == 200
    assert m.json()["masked"] == "0912***678"


# =============================================================================
# PHASE 3 (DETERMINISTIC): Dynamic DAG, OpenRouter MaaS & 4-Stage Decision Engine
# =============================================================================
def test_tc3_1_dynamic_dag_shortcut_vs_full_ats(client: httpx.Client):
    hotfix = client.post("/dag/plan", json={"goal": "Hotfix lỗi chia cho 0 trong hàm parse_phone"})
    assert hotfix.status_code == 200
    hd = hotfix.json()
    assert hd["route_mode"] == "hotfix_shortcut"
    assert hd["use_swarm"] is False
    assert "market_research" in hd["skipped_stages"]
    assert "arch_council_debate" in hd["skipped_stages"]

    ats = client.post(
        "/dag/plan",
        json={"goal": "Xây dựng hệ thống ATS quản lý tuyển dụng tương tự TopCV cho SMB với PDF parser và PII"},
    )
    assert ats.status_code == 200
    ad = ats.json()
    assert ad["route_mode"] == "full_dag"
    assert ad["use_swarm"] is True
    assert len(ad["nodes"]) >= 6


def test_tc3_2_nine_router_maas_cost_savings(client: httpx.Client):
    # Verify /maas/models endpoint reaches 9Router gateway cleanly
    models_resp = client.get("/maas/models")
    assert models_resp.status_code == 200
    assert models_resp.json()["gateway"] == "9router"

    # Mix of 2 reasoning tasks + 8 small code/test/lint tasks
    tasks = [
        ("dag_planning", 3000, 1500),
        ("resume_parser_prompt", 3000, 1500),
        *([("crud_boilerplate", 2500, 1500)] * 4),
        *([("unit_test_gen", 2000, 1200)] * 2),
        *([("lint_fix", 1500, 800)] * 2),
    ]
    total_maas = 0.0
    total_baseline = 0.0
    for kind, tin, tout in tasks:
        r = client.post("/maas/route", json={"task_kind": kind, "tokens_in": tin, "tokens_out": tout})
        assert r.status_code == 200
        d = r.json()
        assert d["gateway"] == "9router"
        total_maas += d["estimated_cost_usd"]
        total_baseline += d["baseline_reasoning_cost_usd"]
    savings_pct = ((total_baseline - total_maas) / total_baseline) * 100.0
    assert savings_pct >= 65.0, f"Expected >= 65% MaaS savings, got {savings_pct:.2f}%"


def test_tc3_3_ats_debate_sync_vs_async_with_xai(client: httpx.Client):
    run_id = f"run-ats-debate-{uuid.uuid4().hex[:6]}"
    assert client.post("/runs", json={"run_id": run_id, "goal_description": "ATS CV Parsing Architecture"}).status_code == 200

    resp = client.post(
        "/decision/evaluate",
        json={
            "run_id": run_id,
            "topic": "CV Parsing: Synchronous REST vs Async Event-driven Redis Queue",
            "domain_key": "ats_cv_architecture",
            "category": "architecture_tradeoff",
            "task_type": "architecture_tradeoff",
            "reversible": True,
            "blast_radius_nodes": 5,
            "gotcha_refs": ["GOTCHA-04", "GOTCHA-19"],
            "arbitrator_model": "openai/o3-mini",
            "proposals": [
                {
                    "option_id": "sync_rest_llm",
                    "agent_role": "techlead",
                    "model_id": "anthropic/claude-sonnet-4",
                    "summary": "Synchronous REST call to LLM on CV upload for instant JSON response",
                    "sla_score": 4.0,
                    "cost_score": 6.0,
                    "security_risk": 5.5,
                    "reversibility": 7.0,
                },
                {
                    "option_id": "async_redis_queue_ws",
                    "agent_role": "secops_dataperf",
                    "model_id": "google/gemini-2.5-pro",
                    "summary": "Async Redis Queue + background worker + WebSocket notification with Upload_ID",
                    "sla_score": 9.5,
                    "cost_score": 4.0,
                    "security_risk": 1.5,
                    "reversibility": 9.0,
                },
            ],
        },
    )
    assert resp.status_code == 200, resp.text
    dec = resp.json()
    assert dec["selected_option"] == "async_redis_queue_ws"
    assert dec["autonomy_tier"] == "tier_2"
    assert dec["escalated_to_human"] is False
    assert dec["heterogeneous_models_verified"] is True
    assert dec["debate_id"] is not None
    assert len(dec["alternatives_rejected"]) == 1
    assert dec["alternatives_rejected"][0]["option_id"] == "sync_rest_llm"

    # Verify persisted in PostgreSQL debate_records
    recs = client.get(f"/decision/records/{run_id}").json()["records"]
    assert len(recs) == 1
    assert recs[0]["selected_option"] == "async_redis_queue_ws"


def test_tc3_4_policy_hard_veto_pii_violation(client: httpx.Client):
    run_id = f"run-veto-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": run_id, "goal_description": "Store raw candidate PII"})
    resp = client.post(
        "/decision/evaluate",
        json={
            "run_id": run_id,
            "topic": "Plaintext candidate phone/CCCD cache",
            "domain_key": "pii_storage",
            "category": "cache_strategy",
            "proposals": [
                {
                    "option_id": "plaintext_cache",
                    "agent_role": "techlead",
                    "model_id": "anthropic/claude-sonnet-4",
                    "summary": "Cache unencrypted CCCD and phone for 40% speed boost",
                    "sla_score": 10.0,
                    "cost_score": 1.0,
                    "security_risk": 9.0,
                    "reversibility": 9.0,
                    "exposes_unencrypted_pii": True,
                }
            ],
        },
    )
    assert resp.status_code == 200
    dec = resp.json()
    assert dec["autonomy_tier"] == "tier_3"
    assert dec["escalated_to_human"] is True
    assert dec["selected_option"] == "ESCALATED_HUMAN_GATE"


def test_tc3_5_low_confidence_margin_triggers_hitl(client: httpx.Client):
    run_id = f"run-margin-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": run_id, "goal_description": "Tie-breaker test"})
    resp = client.post(
        "/decision/evaluate",
        json={
            "run_id": run_id,
            "topic": "Near-tie architecture choice at max round 2",
            "rounds_used": 2,
            "proposals": [
                {
                    "option_id": "opt_a",
                    "agent_role": "techlead",
                    "model_id": "anthropic/claude-sonnet-4",
                    "summary": "Option A",
                    "sla_score": 8.0,
                    "cost_score": 4.0,
                    "security_risk": 2.0,
                    "reversibility": 8.0,
                },
                {
                    "option_id": "opt_b",
                    "agent_role": "secops",
                    "model_id": "google/gemini-2.5-pro",
                    "summary": "Option B",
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
    assert dec["escalated_to_human"] is True
    assert dec["autonomy_tier"] == "tier_3"


def test_tc3_6_swe_debate_empirical_sandbox_resolution(client: httpx.Client):
    run_id = f"run-emp-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": run_id, "goal_description": "VN phone parser empirical check"})

    # Test Candidate A (naive regex) vs Candidate B (phonenumbers E.164) inside real sandbox
    files = {
        "test_phone_a.py": (
            "import re\n"
            "def parse_a(s): return re.search(r'0\\d{9}', s).group(0)\n"
            "def test_vn(): assert parse_a('+84 (0) 912.345.678') == '+84912345678'\n"
        ),
        "test_phone_b.py": (
            "import phonenumbers\n"
            "def parse_b(s):\n"
            "    cleaned = s.replace('(0)', '')\n"
            "    num = phonenumbers.parse(cleaned, 'VN')\n"
            "    return phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)\n"
            "def test_vn(): assert parse_b('+84 (0) 912.345.678') == '+84912345678'\n"
        ),
    }
    res_a = client.post("/sandbox/exec", json={"run_id": run_id, "files": files, "command": ["pytest", "-q", "test_phone_a.py"]}).json()
    res_b = client.post("/sandbox/exec", json={"run_id": run_id, "command": ["pytest", "-q", "test_phone_b.py"]}).json()
    assert res_a["exit_code"] != 0
    assert res_b["exit_code"] == 0

    dec = client.post(
        "/decision/evaluate",
        json={
            "run_id": run_id,
            "topic": "Vietnamese Phone Parser Implementation",
            "task_type": "empirical_code",
            "proposals": [
                {
                    "option_id": "naive_regex",
                    "agent_role": "devpod_a",
                    "model_id": "qwen/qwen-2.5-coder-32b-instruct",
                    "summary": "Naive regex parser",
                    "sla_score": 9.0,
                    "cost_score": 1.0,
                    "security_risk": 1.0,
                    "reversibility": 10.0,
                    "empirical_pass": res_a["exit_code"] == 0,
                    "empirical_latency_ms": res_a["duration_ms"],
                },
                {
                    "option_id": "phonenumbers_e164",
                    "agent_role": "devpod_b",
                    "model_id": "anthropic/claude-sonnet-4",
                    "summary": "phonenumbers E.164 normalization",
                    "sla_score": 8.5,
                    "cost_score": 2.0,
                    "security_risk": 1.0,
                    "reversibility": 10.0,
                    "empirical_pass": res_b["exit_code"] == 0,
                    "empirical_latency_ms": res_b["duration_ms"],
                },
            ],
        },
    ).json()
    assert dec["resolution_protocol"] == "evidence_sandbox_benchmark"
    assert dec["selected_option"] == "phonenumbers_e164"


def test_tc3_7_earned_autonomy_auto_demotion(client: httpx.Client):
    domain = f"dom_demote_{uuid.uuid4().hex[:6]}"
    # 4 clean runs + 1 human override = 20% override rate (> 5% threshold at sample size 5) -> auto-demote to tier_3
    for i in range(5):
        r = client.post(
            "/autonomy/record",
            json={"domain_key": domain, "model_version": "anthropic/claude-sonnet-4", "human_override": (i == 4)},
        )
        assert r.status_code == 200
    assert r.json()["current_tier"] == "tier_3"
    assert "override_rate_exceeded" in r.json()["demoted_reason"]

    # Subsequent decision in this demoted domain MUST be escalated to Tier 3 HITL
    run_id = f"run-dem-{uuid.uuid4().hex[:6]}"
    client.post("/runs", json={"run_id": run_id, "goal_description": "Demoted domain check"})
    dec = client.post(
        "/decision/evaluate",
        json={
            "run_id": run_id,
            "topic": "Low-risk change in demoted domain",
            "domain_key": domain,
            "category": "lint_fix",
            "blast_radius_nodes": 1,
            "proposals": [
                {
                    "option_id": "safe_opt",
                    "agent_role": "devpod",
                    "model_id": "qwen/qwen-2.5-coder-32b-instruct",
                    "summary": "Safe change",
                    "sla_score": 9.0,
                    "cost_score": 1.0,
                    "security_risk": 1.0,
                    "reversibility": 10.0,
                }
            ],
        },
    ).json()
    assert dec["autonomy_tier"] == "tier_3"
    assert dec["escalated_to_human"] is True


def test_tc3_8_prometheus_metrics_endpoint(client: httpx.Client):
    resp = client.get("/metrics")
    assert resp.status_code == 200
    text = resp.text
    for metric_name in (
        "adlc_runs_total",
        "adlc_debates_total",
        "adlc_hitl_escalations_total",
        "adlc_pii_redactions_total",
        "adlc_ast_nodes_total",
    ):
        assert metric_name in text, f"Missing Prometheus metric: {metric_name}"
