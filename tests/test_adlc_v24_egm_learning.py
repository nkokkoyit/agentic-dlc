"""ADLC 2.4 Verification Suite — EGM Goldfish Spec Gate, Self-Improvement Observability,
3-Tier Federated Multi-Project Knowledge, Spec-to-Code Drift & Multi-Project FinOps.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.main_orchestrator import create_app
from app.memory import BilingualHashEmbedder, VectorGotchaStore

os.environ["ADLC_LAZY_INIT"] = "1"
REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_settings() -> Settings:
    return Settings(
        _env_file=None,
        policy_path=str(REPO_ROOT / "policies" / "adlc_policy.yaml"),
        adlc_worker_api_key="wk-v24-test",
        adlc_verifier_api_key="vf-v24-test",
        adlc_admin_api_key="ad-v24-test",
        adlc_llm_gateway="cliproxy",
        cliproxy_api_key="",
    )


class _FakeCollection:
    """In-memory Chroma-like collection for deterministic CI unit testing of 3-Tier VectorGotchaStore."""

    def __init__(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}

    def count(self) -> int:
        return len(self._items)

    def upsert(
        self,
        *,
        ids: list[str],
        embeddings: list[list[float]],
        documents: list[str],
        metadatas: list[dict[str, Any]],
    ) -> None:
        for gid, emb, doc, meta in zip(ids, embeddings, documents, metadatas, strict=False):
            self._items[gid] = {"embedding": emb, "document": doc, "metadata": dict(meta)}

    def get(self, ids: list[str] | None = None, include: list[str] | None = None) -> dict[str, Any]:
        keys = [k for k in ids if k in self._items] if ids is not None else list(self._items.keys())
        return {
            "ids": keys,
            "documents": [self._items[k]["document"] for k in keys],
            "metadatas": [dict(self._items[k]["metadata"]) for k in keys],
        }

    def query(
        self,
        *,
        query_embeddings: list[list[float]],
        n_results: int = 5,
        include: list[str] | None = None,
    ) -> dict[str, Any]:
        q = query_embeddings[0]
        scored: list[tuple[float, str, dict[str, Any]]] = []
        for gid, item in self._items.items():
            dot = sum(a * b for a, b in zip(q, item["embedding"], strict=False))
            dist = max(0.0, 1.0 - dot)
            scored.append((dist, gid, item))
        scored.sort(key=lambda x: x[0])
        top = scored[:n_results]
        return {
            "ids": [[gid for _, gid, _ in top]],
            "documents": [[item["document"] for _, _, item in top]],
            "metadatas": [[dict(item["metadata"]) for _, _, item in top]],
            "distances": [[dist for dist, _, _ in top]],
        }


class _InMemoryVectorStore(VectorGotchaStore):
    def __init__(self) -> None:
        self.embedder = BilingualHashEmbedder()
        self.collection = _FakeCollection()  # type: ignore[assignment]

    def heartbeat(self) -> int:
        return 1


class _InMemoryBus:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self._run_budgets: dict[str, dict[str, Any]] = {}
        self._project_budgets: dict[str, dict[str, Any]] = {}
        self._prefixes: dict[str, str] = {}

    def ping(self) -> bool:
        return True

    def publish_event(self, **kwargs: Any) -> str:
        self.events.append(kwargs)
        return f"ev-{len(self.events)}"

    def check_and_set_prefix_hash(
        self, *, run_id: str, role: str, channel: str, digest: str, ttl_sec: int = 86400
    ) -> bool:
        key = f"{run_id}:{role}:{channel}"
        prev = self._prefixes.get(key)
        self._prefixes[key] = digest
        return prev is not None and prev != digest

    def get_run_budget_usage(self, run_id: str) -> dict[str, Any]:
        return self._run_budgets.get(
            run_id,
            {"tokens_used": 0, "cost_usd_used": 0.0, "topup_tokens": 0, "topup_usd": 0.0},
        )

    def add_run_budget_usage(
        self, *, run_id: str, tokens: int, cost_usd: float, ttl_sec: int = 86400
    ) -> dict[str, Any]:
        cur = dict(self.get_run_budget_usage(run_id))
        cur["tokens_used"] += int(tokens)
        cur["cost_usd_used"] = round(cur["cost_usd_used"] + float(cost_usd), 6)
        self._run_budgets[run_id] = cur
        return cur

    def get_project_budget_usage(self, project_id: str) -> dict[str, Any]:
        return self._project_budgets.get(
            project_id,
            {"project_id": project_id, "tokens_used": 0, "cost_usd_used": 0.0, "runs_count": 0},
        )

    def add_project_budget_usage(
        self,
        *,
        project_id: str,
        tokens: int,
        cost_usd: float,
        increment_run: bool = False,
        ttl_sec: int = 86400 * 30,
    ) -> dict[str, Any]:
        cur = dict(self.get_project_budget_usage(project_id))
        cur["tokens_used"] += int(tokens)
        cur["cost_usd_used"] = round(cur["cost_usd_used"] + float(cost_usd), 6)
        if increment_run:
            cur["runs_count"] += 1
        self._project_budgets[project_id] = cur
        return cur


class _InMemoryDB:
    def __init__(self) -> None:
        self.eff_rows: list[dict[str, Any]] = []
        self.snap_rows: list[dict[str, Any]] = []
        self.traces: list[dict[str, Any]] = []

    def ping(self) -> bool:
        return True

    def record_trace(self, **kwargs: Any) -> None:
        self.traces.append(kwargs)

    def record_pii_audit(self, **kwargs: Any) -> None:
        pass

    def record_gotcha_outcome(
        self,
        *,
        gotcha_id: str,
        project_id: str = "default",
        run_id: str | None = None,
        outcome: str = "PREVENTED",
        notes: str = "",
    ) -> int:
        norm = outcome.strip().upper()
        if norm not in ("PREVENTED", "REPEATED", "FALSE_POSITIVE"):
            raise ValueError("invalid outcome")
        eid = len(self.eff_rows) + 1
        self.eff_rows.append(
            {
                "event_id": eid,
                "gotcha_id": gotcha_id,
                "project_id": project_id,
                "run_id": run_id,
                "outcome": norm,
                "notes": notes,
            }
        )
        return eid

    def record_learning_snapshot(self, **kwargs: Any) -> int:
        sid = len(self.snap_rows) + 1
        self.snap_rows.append({"snapshot_id": sid, **kwargs})
        return sid

    def get_improvement_metrics(self, *, project_id: str | None = None) -> dict[str, Any]:
        eff = [r for r in self.eff_rows if not project_id or r["project_id"] == project_id]
        snaps = [s for s in self.snap_rows if not project_id or s["project_id"] == project_id]
        prevented = sum(1 for r in eff if r["outcome"] == "PREVENTED")
        repeated = sum(1 for r in eff if r["outcome"] == "REPEATED")
        fps = sum(1 for r in eff if r["outcome"] == "FALSE_POSITIVE")
        denom = prevented + repeated
        projs_per_g: dict[str, set[str]] = {}
        fp_per_g: dict[str, int] = {}
        for r in eff:
            gid = r["gotcha_id"]
            if r["outcome"] == "PREVENTED":
                projs_per_g.setdefault(gid, set()).add(r["project_id"])
            elif r["outcome"] == "FALSE_POSITIVE":
                fp_per_g[gid] = fp_per_g.get(gid, 0) + 1

        learned = [s for s in snaps if not s.get("is_shadow_baseline")]
        baseline = [s for s in snaps if s.get("is_shadow_baseline")]
        fpgr_delta = round(learned[-1]["first_pass_gate_rate"] - learned[0]["first_pass_gate_rate"], 2) if len(learned) >= 2 else 0.0
        rdr_delta = round(learned[-1]["repeat_defect_rate"] - learned[0]["repeat_defect_rate"], 2) if len(learned) >= 2 else 0.0
        cpac_delta = round(learned[-1]["cpac_usd"] - learned[0]["cpac_usd"], 6) if len(learned) >= 2 else 0.0

        shadow: dict[str, Any] = {"available": False}
        if baseline and learned:
            b, l_cur = baseline[-1], learned[-1]
            shadow = {
                "available": True,
                "baseline_sprint": b["sprint_name"],
                "learned_sprint": l_cur["sprint_name"],
                "delta_fpgr_pct": round(l_cur["first_pass_gate_rate"] - b["first_pass_gate_rate"], 2),
                "delta_rdr_pct": round(l_cur["repeat_defect_rate"] - b["repeat_defect_rate"], 2),
                "delta_cpac_usd": round(l_cur["cpac_usd"] - b["cpac_usd"], 6),
                "causal_improvement_confirmed": (
                    l_cur["first_pass_gate_rate"] > b["first_pass_gate_rate"]
                    and l_cur["repeat_defect_rate"] <= b["repeat_defect_rate"]
                ),
            }

        return {
            "project_id": project_id or "all",
            "gotcha_stats": {
                "total_events": len(eff),
                "prevented": prevented,
                "repeated": repeated,
                "false_positives": fps,
                "prevention_rate_pct": round((prevented / denom) * 100.0, 2) if denom else 0.0,
                "repeat_defect_rate_pct": round((repeated / denom) * 100.0, 2) if denom else 0.0,
                "promotion_candidates": sorted(g for g, ps in projs_per_g.items() if len(ps) >= 2),
                "decay_candidates": sorted(g for g, c in fp_per_g.items() if c >= 2),
            },
            "trend": {
                "snapshots_count": len(learned),
                "snapshots": learned,
                "fpgr_delta_pct": fpgr_delta,
                "rdr_delta_pct": rdr_delta,
                "cpac_delta_usd": cpac_delta,
                "is_improving": fpgr_delta > 0 and rdr_delta <= 0,
            },
            "shadow_ab_audit": shadow,
        }


class _FakeSandbox:
    def ping_proxy(self) -> bool:
        return True

    def count_active_sandboxes(self) -> int:
        return 0


class _FakeMaaS:
    gateway_name = "cliproxy"

    def __init__(self, llm_content: str | None = None) -> None:
        self.llm_content = llm_content
        self.calls: list[dict[str, Any]] = []

    def probe_gateway(self) -> dict[str, Any]:
        return {"ok": True, "api_key_configured": False}

    def verify_heterogeneity(self) -> dict[str, Any]:
        return {"anti_bias_ready": True}

    def evaluate_budget_state(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "hard_stopped": False,
            "graceful_downgrade": False,
            "tokens_used": 0,
            "cost_usd_used": 0.0,
            "effective_usd_cap": 10.0,
            "effective_tokens_cap": 100000,
        }

    def complete_sync(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if self.llm_content is None:
            return {
                "content": "mock_ok",
                "model_id": "gemini-3.1-flash-lite",
                "mode": "mock_dry_run",
                "tokens_in": 100,
                "tokens_out": 50,
                "cost_usd": 0.000023,
                "latency_ms": 12.0,
            }
        return {
            "content": self.llm_content,
            "model_id": "gemini-3.1-flash-lite",
            "mode": "live_cliproxy",
            "tokens_in": 180,
            "tokens_out": 70,
            "cost_usd": 0.000035,
            "latency_ms": 420.0,
        }


def _make_client(llm_content: str | None = None) -> tuple[TestClient, _InMemoryVectorStore, _FakeMaaS]:
    vec = _InMemoryVectorStore()
    bus = _InMemoryBus()
    db = _InMemoryDB()
    maas = _FakeMaaS(llm_content=llm_content)
    app = create_app(
        settings=_make_settings(),
        bus=bus,
        vector_store=vec,
        db_store=db,
        maas_router=maas,  # type: ignore[arg-type]
        sandbox_runner=_FakeSandbox(),
        run_startup_hooks=False,
    )
    return TestClient(app), vec, maas


def test_sprint1_goldfish_spec_gate_blocks_vague_spec_and_passes_ready_spec() -> None:
    """Sprint 1: Stateless Goldfish Spec Gate catches ambiguous/incomplete specs at 0 tokens & enforces DAG precheck."""
    llm_json = json.dumps(
        {
            "paraphrased_intent": "Add webhook delivery with exponential retry and idempotency key table.",
            "blind_spots": [],
            "comprehension_verdict": "CLEAR",
        }
    )
    client, _, maas = _make_client(llm_content=llm_json)
    wk = {"Authorization": "Bearer wk-v24-test"}

    vague_spec = "# Webhook Feature\nAdd webhooks to the app. Retry policy TBD and maybe add a table later."
    r_vague = client.post(
        "/spec/review",
        headers=wk,
        json={"run_id": "run-spec-1", "spec_markdown": vague_spec, "use_llm": True},
    )
    assert r_vague.status_code == 200
    d_vague = r_vague.json()
    assert d_vague["passed"] is False
    assert d_vague["context_isolated"] is True
    assert d_vague["tokens_used"] == 0
    assert "TBD" in d_vague["ambiguous_terms"]
    assert len(maas.calls) == 0  # Short-circuited at 0 tokens before calling LLM

    # DAG Plan with enforce_spec_gate=True must reject vague spec with 422
    r_dag_block = client.post(
        "/dag/plan",
        headers=wk,
        json={"goal": "Build webhooks", "spec_markdown": vague_spec, "enforce_spec_gate": True},
    )
    assert r_dag_block.status_code == 422
    assert r_dag_block.json()["detail"]["code"] == "SPEC_GATE_NOT_READY"

    # Complete, concrete spec passes 0-token readiness AND context-isolated Goldfish LLM check
    ready_spec = """
    # Webhook Delivery Spec
    - Files: `src/server/webhooks.py`, `tests/test_webhooks.py`
    - API: `POST /api/webhooks/dispatch` and `GET /api/webhooks/status`
    - Schema: `CREATE TABLE webhook_deliveries (id TEXT PRIMARY KEY, status TEXT)` via alembic migration
    - Edge Cases: timeout 5s, retry with idempotency key, return 422 on invalid URL, redact PII
    - Verification: run `pytest tests/test_webhooks.py` and `ruff check`
    """
    r_ready = client.post(
        "/spec/review",
        headers=wk,
        json={"run_id": "run-spec-2", "spec_markdown": ready_spec, "use_llm": True},
    )
    assert r_ready.status_code == 200
    d_ready = r_ready.json()
    assert d_ready["passed"] is True
    assert d_ready["readiness_score"] == 100.0
    assert d_ready["mode"] == "goldfish_llm_live"
    assert d_ready["comprehension_verdict"] == "CLEAR"
    assert maas.calls[-1]["role"] == "code_small"
    assert maas.calls[-1]["channel"] == "goldfish_spec_gate"

    # DAG Plan with enforce_spec_gate=True succeeds on ready spec
    r_dag_ok = client.post(
        "/dag/plan",
        headers=wk,
        json={"goal": "Build webhooks", "spec_markdown": ready_spec, "enforce_spec_gate": True},
    )
    assert r_dag_ok.status_code == 200
    assert r_dag_ok.json()["spec_gate"]["passed"] is True


def test_sprint2_self_improvement_observability_and_shadow_ab_audit() -> None:
    """Sprint 2: Quantitatively verify Repeat Defect Rate, FPGR trend, Promotion/Decay queues & Shadow A/B delta."""
    client, _, _ = _make_client()
    wk = {"Authorization": "Bearer wk-v24-test"}
    vf = {"Authorization": "Bearer vf-v24-test"}

    # Record gotcha outcomes across 2 projects -> triggers promotion candidate for GOTCHA-CSP
    for proj in ("proj_hsk", "proj_erp"):
        r = client.post(
            "/learning/gotcha-outcome",
            headers=wk,
            json={"gotcha_id": "GOTCHA-CSP", "project_id": proj, "outcome": "PREVENTED"},
        )
        assert r.status_code == 200

    # Record 2 false positives on GOTCHA-NOISY -> triggers decay candidate
    for _ in range(2):
        client.post(
            "/learning/gotcha-outcome",
            headers=wk,
            json={"gotcha_id": "GOTCHA-NOISY", "project_id": "proj_hsk", "outcome": "FALSE_POSITIVE"},
        )

    # Record Shadow Baseline + 2 Learned Sprints showing genuine improvement
    client.post(
        "/learning/snapshots",
        headers=wk,
        json={
            "project_id": "proj_hsk",
            "sprint_name": "shadow-baseline-no-memory",
            "first_pass_gate_rate": 52.0,
            "repeat_defect_rate": 28.0,
            "mean_sandbox_retries": 2.6,
            "goldfish_early_catch_rate": 0.0,
            "cpac_usd": 0.095,
            "is_shadow_baseline": True,
        },
    )
    client.post(
        "/learning/snapshots",
        headers=wk,
        json={
            "project_id": "proj_hsk",
            "sprint_name": "sprint-1",
            "first_pass_gate_rate": 64.0,
            "repeat_defect_rate": 18.0,
            "mean_sandbox_retries": 2.0,
            "goldfish_early_catch_rate": 35.0,
            "cpac_usd": 0.062,
        },
    )
    client.post(
        "/learning/snapshots",
        headers=wk,
        json={
            "project_id": "proj_hsk",
            "sprint_name": "sprint-2",
            "first_pass_gate_rate": 88.0,
            "repeat_defect_rate": 4.0,
            "mean_sandbox_retries": 1.15,
            "goldfish_early_catch_rate": 68.0,
            "cpac_usd": 0.029,
        },
    )

    m_all = client.get("/metrics/improvement", headers=vf).json()
    assert m_all["gotcha_stats"]["prevention_rate_pct"] == 100.0
    assert m_all["gotcha_stats"]["repeat_defect_rate_pct"] == 0.0
    assert "GOTCHA-CSP" in m_all["gotcha_stats"]["promotion_candidates"]
    assert "GOTCHA-NOISY" in m_all["gotcha_stats"]["decay_candidates"]

    m_hsk = client.get("/metrics/improvement?project_id=proj_hsk", headers=vf).json()
    assert m_hsk["trend"]["is_improving"] is True
    assert m_hsk["trend"]["fpgr_delta_pct"] == 24.0
    assert m_hsk["trend"]["rdr_delta_pct"] == -14.0
    assert m_hsk["trend"]["cpac_delta_usd"] < 0
    assert m_hsk["shadow_ab_audit"]["available"] is True
    assert m_hsk["shadow_ab_audit"]["causal_improvement_confirmed"] is True
    assert m_hsk["shadow_ab_audit"]["delta_fpgr_pct"] == 36.0


def test_sprint3_three_tier_multi_project_isolation_promotion_and_decay() -> None:
    """Sprint 3: Zero cross-project leakage for project_local, stack_domain sharing, anonymize-promote & 90d decay."""
    client, _, _ = _make_client()
    wk = {"Authorization": "Bearer wk-v24-test"}
    ad = {"Authorization": "Bearer ad-v24-test"}

    # 1. Project-local gotcha for proj_hsk (must NOT leak to proj_payment)
    client.post(
        "/memory/gotchas",
        headers=wk,
        json={
            "gotcha_id": "G-HSK-LOCAL",
            "title": "HSK SRS SM-2 formula guard",
            "content": "In proj_hsk table srs_cards, never reset ease_factor below 1.3 during alembic migration.",
            "tier": "project_local",
            "project_id": "proj_hsk",
            "reason": "Preserve learner SRS intervals",
        },
    )
    # 2. Stack-domain gotcha for python-fastapi + postgres-16
    client.post(
        "/memory/gotchas",
        headers=wk,
        json={
            "gotcha_id": "G-PG-STACK",
            "title": "PostgreSQL FK downgrade order",
            "content": "Always drop child tables before users table in alembic migration on postgres-16.",
            "tier": "stack_domain",
            "project_id": "global",
            "stack_tags": "python-fastapi,postgres-16",
            "reason": "Avoid DependentObjectsStillExist on PostgreSQL",
        },
    )
    # 3. Stale gotcha (>90 days) for decay test
    old_ts = (datetime.now(UTC) - timedelta(days=120)).isoformat()
    client.post(
        "/memory/gotchas",
        headers=wk,
        json={
            "gotcha_id": "G-STALE-90D",
            "title": "Old legacy rule",
            "content": "Deprecated python 3.8 workaround.",
            "tier": "global_dna",
            "last_hit_at": old_ts,
            "reason": "Legacy",
        },
    )

    # Query from proj_hsk -> sees G-HSK-LOCAL + G-PG-STACK
    q_hsk = client.post(
        "/memory/gotchas/query",
        headers=wk,
        json={
            "query": "alembic migration table postgres srs_cards",
            "top_k": 5,
            "project_id": "proj_hsk",
            "stack_tags": ["python-fastapi", "postgres-16"],
        },
    ).json()["results"]
    hsk_ids = {r["gotcha_id"] for r in q_hsk}
    assert "G-HSK-LOCAL" in hsk_ids
    assert "G-PG-STACK" in hsk_ids

    # Query from proj_payment -> MUST NOT see G-HSK-LOCAL, MUST see G-PG-STACK (zero cold-start!)
    q_pay = client.post(
        "/memory/gotchas/query",
        headers=wk,
        json={
            "query": "alembic migration table postgres srs_cards",
            "top_k": 5,
            "project_id": "proj_payment",
            "stack_tags": ["python-fastapi", "postgres-16"],
        },
    ).json()["results"]
    pay_ids = {r["gotcha_id"] for r in q_pay}
    assert "G-HSK-LOCAL" not in pay_ids
    assert "G-PG-STACK" in pay_ids

    # Promote G-HSK-LOCAL -> worker forbidden (403), human_admin succeeds & scrubs proj_hsk + srs_cards
    r_forbid = client.post(
        "/memory/gotchas/G-HSK-LOCAL/promote",
        headers=wk,
        json={"target_tier": "global_dna", "redact_terms": ["srs_cards"]},
    )
    assert r_forbid.status_code == 403

    r_prom = client.post(
        "/memory/gotchas/G-HSK-LOCAL/promote",
        headers=ad,
        json={"target_tier": "global_dna", "redact_terms": ["srs_cards"]},
    )
    assert r_prom.status_code == 200
    assert r_prom.json()["promoted_to_tier"] == "global_dna"

    # Now proj_payment CAN see the anonymized global rule, with zero leaked project/table names
    q_pay_after = client.post(
        "/memory/gotchas/query",
        headers=wk,
        json={"query": "alembic migration ease_factor", "top_k": 5, "project_id": "proj_payment"},
    ).json()["results"]
    promoted_doc = next(r["document"] for r in q_pay_after if r["gotcha_id"] == "G-HSK-LOCAL")
    assert "proj_hsk" not in promoted_doc
    assert "srs_cards" not in promoted_doc
    assert "[PROJECT_REDACTED]" in promoted_doc

    # Run Knowledge Decay -> archives G-STALE-90D
    r_decay = client.post("/memory/gotchas/decay", headers=ad, json={"stale_days": 90, "max_false_positives": 2})
    assert r_decay.status_code == 200
    archived_ids = {a["gotcha_id"] for a in r_decay.json()["archived"]}
    assert "G-STALE-90D" in archived_ids


def test_sprint4_spec_to_code_drift_and_multi_project_finops() -> None:
    """Sprint 4: 0-token Spec-to-Code Drift catches route/file mismatches and Redis tracks per-project FinOps."""
    client, _, _ = _make_client()
    wk = {"Authorization": "Bearer wk-v24-test"}
    vf = {"Authorization": "Bearer vf-v24-test"}

    spec_md = """
    ## Design
    - Files: `src/server/main.py`, `src/server/missing_module.py`
    - Endpoints:
      - GET /api/profile
      - POST /api/roleplay/next
    """
    backend_py = """
    @app.get('/api/profile')
    def get_profile(): ...
    @app.post('/api/undocumented')
    def extra(): ...
    """
    r_drift = client.post(
        "/verify/spec-drift",
        headers=vf,
        json={"spec_markdown": spec_md, "backend_code": backend_py, "repo_files": ["src/server/main.py"]},
    )
    assert r_drift.status_code == 200
    d = r_drift.json()
    assert d["passed"] is False
    assert d["llm_tokens_used"] == 0
    assert "POST /api/roleplay/next" in d["missing_routes_in_code"]
    assert "POST /api/undocumented" in d["undocumented_routes_in_spec"]
    assert "src/server/missing_module.py" in d["missing_files_in_repo"]

    # Synced spec -> passes with 0 drift
    r_sync = client.post(
        "/verify/spec-drift",
        headers=vf,
        json={
            "spec_markdown": "Files: `src/server/main.py`\nGET /api/profile",
            "backend_code": "@app.get('/api/profile')\ndef get_profile(): ...",
            "repo_files": ["src/server/main.py"],
        },
    )
    assert r_sync.status_code == 200
    assert r_sync.json()["passed"] is True
    assert r_sync.json()["drift_count"] == 0

    # Per-project FinOps budget tracking
    r_comp = client.post(
        "/maas/complete",
        headers=wk,
        json={
            "run_id": "run-proj-1",
            "role": "code_small",
            "system_prompt": "You are a coder.",
            "user_prompt": "Write a helper.",
            "project_id": "proj_hsk",
        },
    )
    assert r_comp.status_code == 200
    assert r_comp.json()["project_budget_usage"]["project_id"] == "proj_hsk"
    assert r_comp.json()["project_budget_usage"]["tokens_used"] == 150

    r_bud = client.get("/projects/proj_hsk/budget", headers=vf)
    assert r_bud.status_code == 200
    assert r_bud.json()["tokens_used"] == 150
    assert r_bud.json()["cost_usd_used"] > 0
