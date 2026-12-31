import os
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.archaeology import build_preflight_dossier, parse_git_numstat_log, scan_git_repository_archaeology
from app.auth import (
    ROLE_HUMAN_ADMIN,
    ROLE_VERIFIER,
    ROLE_WORKER,
    AuthPrincipal,
    enforce_verifier_readonly,
    require_roles,
)
from app.config import Settings, get_settings
from app.contract_parity import check_contract_ui_parity, check_spec_to_code_drift
from app.dag_planner import DAGNode, DynamicDAGPlanner
from app.decision_engine import DecisionRequest, TeamDecisionEngine
from app.discovery_squad import (
    build_discovery_brief,
    check_phase0_gate,
    evaluate_competitor_benchmark,
    evaluate_knowledge_pack,
)
from app.evidence_court import AdversarialAttack, CandidateProposal, evaluate_evidence_arbitration
from app.maas_router import NineRouterMaaSGateway
from app.memory import PostgresVectorGotchaStore, RedisEventBus, RelationalAuditGraphStore, VectorGotchaStore
from app.mutation_gate import run_lightweight_mutation_gate
from app.policy_engine import PIIRedactor, PolicyEngine
from app.rule_crystallizer import verify_draft_rule_three_layers
from app.sandbox_runner import HardenedSandboxRunner
from app.skill_registry import (
    audit_external_skill_safety,
    discover_external_skill_candidates,
    load_local_skills,
    select_optimal_execution_strategy,
)
from app.smoke_ui import SMOKE_CONSOLE_HTML
from app.spec_gate import GoldfishSpecGate
from app.work_order_broker import (
    build_work_order_context_pack,
    run_independent_work_order_verification,
)


# --- Request Schemas ---
class CreateRunReq(BaseModel):
    run_id: str
    goal_description: str
    route_mode: str = "full_dag"


class CompleteRunReq(BaseModel):
    status: str = "DONE"
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    cycle_time_sec: float = 0.0


class PDCAMetricReq(BaseModel):
    run_id: str
    sprint_name: str
    error_rate: float
    reduction_pct: float
    automation_rate: float
    decision_accuracy_pct: float
    adaptation_time_sec: float
    cost_per_accepted_change_usd: float


class GotchaReq(BaseModel):
    gotcha_id: str
    title: str
    content: str
    category: str = "general"
    severity: str = "high"
    source_run: str = "manual"
    scope_domains: str = "global"
    reason: str = ""
    exception: str = ""
    active: bool = True
    tier: str = "global_dna"  # global_dna | stack_domain | project_local
    project_id: str = "global"
    stack_tags: str = ""
    last_hit_at: str | None = None
    false_positive_count: int = 0


class GotchaQueryReq(BaseModel):
    query: str
    top_k: int = 3
    domain: str | None = None
    min_similarity: float | None = None
    project_id: str | None = None
    stack_tags: list[str] | None = None


class GotchaPromoteReq(BaseModel):
    target_tier: str = "stack_domain"  # stack_domain | global_dna
    stack_tags: str = ""
    redact_terms: list[str] = Field(default_factory=list)


class GotchaDecayReq(BaseModel):
    stale_days: int = 90
    max_false_positives: int = 2


class ASTIndexReq(BaseModel):
    repo_name: str
    files: dict[str, str]


class BoardPublishReq(BaseModel):
    run_id: str
    actor: str
    event_type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    stream: str | None = None


class BoardReadReq(BaseModel):
    group: str
    consumer: str
    count: int = 20
    stream: str | None = None
    ack: bool = True


class SandboxExecReq(BaseModel):
    run_id: str
    command: list[str]
    files: dict[str, str] = Field(default_factory=dict)
    workspace_mode: str = "rw"
    timeout_sec: int | None = None
    actor: str = "devpod_sandbox"
    use_none_network: bool = False


class SandboxLoopReq(BaseModel):
    run_id: str
    command: list[str]
    files: dict[str, str] = Field(default_factory=dict)
    max_retries: int = 3
    timeout_sec: int = 10
    domain_key: str = "sandbox_tdd"
    model_version: str = "unknown"


class DAGPlanReq(BaseModel):
    goal: str
    inject_gotchas: bool = True
    domain: str | None = None
    custom_nodes: list[DAGNode] | None = None
    repo_structure: list[str] | None = None
    project_id: str | None = None
    stack_tags: list[str] | None = None
    spec_markdown: str | None = None
    enforce_spec_gate: bool = False


class MaaSRouteReq(BaseModel):
    task_kind: str
    tokens_in: int = 2000
    tokens_out: int = 1000


class MaaSCompleteReq(BaseModel):
    run_id: str
    role: str = "code_small"
    action_name: str = "llm_completion"
    system_prompt: str
    user_prompt: str
    max_tokens: int = 800
    messages: list[dict[str, str]] | None = None
    project_id: str | None = None


class AutonomyOutcomeReq(BaseModel):
    domain_key: str
    model_version: str
    human_override: bool = False


class AutonomyPromoteReq(BaseModel):
    domain_key: str
    model_version: str
    evidence: str


class CeilingCreateReq(BaseModel):
    run_id: str | None = None
    domain_key: str = "general"
    title: str
    diagnosis: str = "model-ceiling"  # underspecified | missing-check | model-ceiling
    model_version: str = "unknown"
    failing_check: str
    observed_output: str = ""
    next_try_hint: str = ""


class CeilingSolveReq(BaseModel):
    solved_by_model: str
    resolution_note: str = ""


class SupervisorReviewReq(BaseModel):
    run_id: str
    goal: str
    summary: str
    has_changes: bool = False
    tool_calls: int = 0
    diff_summary: str = ""


class HITLResolveReq(BaseModel):
    decision: str  # APPROVED | REJECTED
    approver_id: str
    rationale: str
    expected_diff_sha256: str | None = None
    model_version: str = "unknown"
    topup_usd: float | None = None
    topup_tokens: int | None = None
    requeue_on_reject: bool = False


class ContractParityReq(BaseModel):
    backend_code: str
    openapi_markdown: str
    frontend_js: str
    ui_optional_paths: list[str] | None = None


class SpecReviewReq(BaseModel):
    run_id: str
    spec_markdown: str
    use_llm: bool = False
    min_readiness_score: float = 80.0


class SpecDriftReq(BaseModel):
    spec_markdown: str
    backend_code: str
    repo_files: list[str] | None = None


class GotchaOutcomeReq(BaseModel):
    gotcha_id: str
    project_id: str = "default"
    run_id: str | None = None
    outcome: str = "PREVENTED"  # PREVENTED | REPEATED | FALSE_POSITIVE
    notes: str = ""


class LearningSnapshotReq(BaseModel):
    project_id: str = "default"
    sprint_name: str
    first_pass_gate_rate: float
    repeat_defect_rate: float
    mean_sandbox_retries: float
    goldfish_early_catch_rate: float = 0.0
    cpac_usd: float = 0.0
    hitl_reject_rate: float = 0.0
    is_shadow_baseline: bool = False


class HarnessStateReq(BaseModel):
    project_id: str = "default"
    invariants: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)


class ArchaeologyScanReq(BaseModel):
    project_id: str = "default"
    repo_path: str | None = None
    raw_git_log: str | None = None
    max_commits: int = 200
    max_files_per_commit: int = 15
    min_shared_fixes: int = 3
    min_co_change_ratio: float = 0.40


class RuntimeErrorIngestReq(BaseModel):
    project_id: str = "default"
    file_path: str
    error_signature: str
    occurrences_90d: int = 1


class ArchaeologyDossierReq(BaseModel):
    project_id: str = "default"
    target_files: list[str]
    max_chars: int = 1100


class MutationGateReq(BaseModel):
    project_id: str = "default"
    run_id: str | None = None
    target_file_path: str
    source_code: str
    test_file_path: str
    test_code: str
    extra_files: dict[str, str] = Field(default_factory=dict)
    changed_lines: list[int] | None = None
    unified_diff: str | None = None
    critical_lines: list[int] | None = None
    max_mutants: int = 12
    min_score: float = 0.80
    waived_mutant_ids: list[str] = Field(default_factory=list)


class ArbitrationProposalItem(BaseModel):
    author_family: str
    target_file: str
    patched_source: str
    assumptions: list[str] = Field(default_factory=list)
    blast_radius_nodes: int = 1
    diff_lines: int = 0


class ArbitrationAttackItem(BaseModel):
    author_family: str
    target_family: str
    test_code: str
    test_file_name: str = "test_adversarial_attack.py"


class EvidenceArbitrationReq(BaseModel):
    project_id: str = "default"
    run_id: str | None = None
    autonomy_tier: str = "tier_3"  # tier_2 (single proposer + adversarial) | tier_3 (blind triad matrix)
    context_payload: str = ""
    existing_test_file: str
    existing_test_code: str
    proposals: list[ArbitrationProposalItem]
    attacks: list[ArbitrationAttackItem] = Field(default_factory=list)
    extra_files: dict[str, str] = Field(default_factory=dict)


class RuleCrystallizeReq(BaseModel):
    rule_id: str | None = None
    project_id: str = "default"
    tier: str = "project_local"
    source_type: str = "ADVERSARIAL_TEST"  # ADVERSARIAL_TEST | HITL_REJECT | MANUAL
    source_ref_id: str = ""
    engine: str = "PYTHON_AST_GUARD"  # PYTEST_REGRESSION | REGEX_GUARD | PYTHON_AST_GUARD | SEMGREP_YAML
    rule_payload: str
    buggy_code: str = ""
    fixed_code: str = ""
    baseline_repo_files: dict[str, str] = Field(default_factory=dict)
    max_baseline_fp_rate: float = 0.05


class RulePromoteReq(BaseModel):
    target_status: str = "ACTIVE"
    approved_by: str
    target_tier: str | None = None


class RuleExecutionReq(BaseModel):
    run_id: str | None = None
    verdict: str  # HIT_BLOCKED | HIT_SHADOW | HIT_WAIVED_FP | CLEAN
    waive_reason: str = ""
    exec_ms: int = 0


class RuleDecayReq(BaseModel):
    min_precision: float = 0.85
    min_precision_samples: int = 5
    stale_days_threshold: int = 180


class DiscoveryBenchmarkReq(BaseModel):
    project_id: str = "default"
    run_id: str | None = None
    product_idea: str
    target_audience: str
    competitors: list[dict[str, Any]]
    proposed_usps: list[str]
    use_llm: bool = False


class DiscoveryKnowledgePackReq(BaseModel):
    project_id: str = "default"
    domain_name: str
    official_standards: list[dict[str, Any]]
    datasets: list[dict[str, Any]]
    scoring_rubrics: list[str]
    privacy_profile: dict[str, Any] = Field(default_factory=dict)


class DiscoveryBriefReq(BaseModel):
    project_id: str = "default"
    run_id: str | None = None
    milestones: list[str]
    use_llm: bool = False


class WorkOrderCreateReq(BaseModel):
    order_id: str | None = None
    run_id: str | None = None
    project_id: str = "default"
    repo_url: str = ""
    base_branch: str = "main"
    target_branch: str | None = None
    goal: str
    spec_markdown: str = ""
    allowed_paths: list[str] = Field(default_factory=list)
    allow_privileged_paths: bool = False
    verify_commands: list[Any] = Field(default_factory=list)
    role: str = "auto"
    requested_model: str | None = None
    strict_live_models: bool = False
    max_retries: int = 3
    stack_tags: list[str] | None = None
    max_skills: int = 2
    skill_tokens_budget: int = 900
    auto_hunt_skills: bool = True


class RunnerRegisterReq(BaseModel):
    worker_id: str
    runner_type: str = "cliproxy_openai"  # cliproxy_openai | claude_code | codex_cli | opencode | agy_worker
    capabilities: list[str] = Field(default_factory=lambda: ["git", "python", "cliproxy"])
    status: str = "ONLINE"
    metadata: dict[str, Any] = Field(default_factory=dict)


class RunnerLeaseReq(BaseModel):
    worker_id: str
    project_id: str | None = None
    lease_ttl_sec: int = 300


class RunnerHeartbeatReq(BaseModel):
    worker_id: str
    order_id: str
    lease_ttl_sec: int = 300
    progress_note: str = ""


class RunnerSubmitReq(BaseModel):
    worker_id: str
    order_id: str
    branch_name: str = ""
    commit_sha: str = ""
    diff_sha256: str = ""
    changed_files: list[str] = Field(default_factory=list)
    files_snapshot: dict[str, str] = Field(default_factory=dict)
    git_diff: str = ""
    model_used: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    runner_summary: str = ""
    verify_exit_code: int | None = None
    verify_output: str = ""
    enable_cross_family_review: bool = False
    run_sandbox_verify: bool = False


class SkillRecommendReq(BaseModel):
    project_id: str = "default"
    goal: str
    spec_markdown: str = ""
    role: str = "auto"
    allowed_paths: list[str] = Field(default_factory=list)
    stack_tags: list[str] = Field(default_factory=list)
    max_skills: int = 2
    skill_tokens_budget: int = 900
    persist_proposals: bool = True


class SkillHuntReq(BaseModel):
    project_id: str = "default"
    goal: str
    stack_tags: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    live_probe_url: str | None = None
    persist_proposals: bool = True


class SkillProposalDecisionReq(BaseModel):
    decision: str  # ADOPTED | SHADOW | REJECTED
    approver_id: str
    rationale: str = ""


class SkillAuditContentReq(BaseModel):
    raw_markdown: str
    license_name: str = "MIT"
    source_repo: str = ""
    source_url: str = ""



def _serialize_row(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in row.items():
        if hasattr(v, "isoformat"):
            out[k] = v.isoformat()
        elif isinstance(v, (int, float, str, bool, list, dict)) or v is None:
            out[k] = v
        else:
            out[k] = float(v)
    return out


def create_app(
    *,
    settings: Settings | None = None,
    bus: Any | None = None,
    vector_store: Any | None = None,
    db_store: Any | None = None,
    policy_engine: PolicyEngine | None = None,
    decision_engine: TeamDecisionEngine | None = None,
    maas_router: NineRouterMaaSGateway | None = None,
    sandbox_runner: Any | None = None,
    dag_planner: DynamicDAGPlanner | None = None,
    run_startup_hooks: bool = True,
) -> FastAPI:
    """Create the hardened ADLC 3.0 Control Plane FastAPI application (DI-friendly for CI unit tests)."""
    cfg = settings or get_settings()
    _bus = bus or RedisEventBus(cfg.redis_host, cfg.redis_port, cfg.redis_password)
    if vector_store is not None:
        _vector = vector_store
    elif cfg.adlc_vector_backend.strip().lower() == "chroma":
        _vector = VectorGotchaStore(cfg.chroma_host, cfg.chroma_port)
    else:
        _vector = PostgresVectorGotchaStore(cfg.db_uri, rls_role=cfg.adlc_rls_app_role)
    _db = db_store or RelationalAuditGraphStore(cfg.db_uri)
    _policy = policy_engine or PolicyEngine(cfg.policy_path)
    _finops = _policy.finops_config
    _decision = decision_engine or TeamDecisionEngine(_policy, _db, _bus)
    _maas = maas_router or NineRouterMaaSGateway(
        cfg,
        bus=_bus,
        prefix_ttl_sec=int(_finops.get("prefix_hash_ttl_sec", 86400)),
        cached_discount_ratio=float(_finops.get("cached_input_discount_ratio", 0.25)),
        retry_max_attempts=int(_finops.get("retry_max_attempts", 3)),
        retry_base_delay_sec=float(_finops.get("retry_base_delay_sec", 0.5)),
    )
    _sandbox = sandbox_runner or HardenedSandboxRunner(cfg, _db, _bus)
    _dag = dag_planner or DynamicDAGPlanner()
    _spec_gate = GoldfishSpecGate(_maas)

    auth_any = require_roles(ROLE_VERIFIER, ROLE_WORKER, ROLE_HUMAN_ADMIN)
    auth_worker = require_roles(ROLE_WORKER, ROLE_HUMAN_ADMIN)
    auth_admin = require_roles(ROLE_HUMAN_ADMIN)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if run_startup_hooks:
            _db.ensure_v22_schema()
            _vector.seed_ats_baseline_gotchas()
            _sandbox.ensure_isolated_network()
        yield

    application = FastAPI(
        title="Agentic ADLC 3.0 Control Plane (Self-Crystallizing Zero-Trust Software Factory)",
        version="3.0.0",
        lifespan=lifespan,
    )
    application.dependency_overrides[get_settings] = lambda: cfg

    # --- Public Probes & Smoke Console Shell ---
    @application.get("/", response_class=HTMLResponse)
    def smoke_console() -> str:
        return SMOKE_CONSOLE_HTML

    @application.get("/livez")
    def livez() -> dict[str, str]:
        """Zero-dependency liveness probe for container orchestrators."""
        return {
            "status": "alive",
            "version": "3.0.0",
            "policy_version": _policy.version,
            "vector_backend": cfg.adlc_vector_backend,
        }

    def _compute_readiness() -> tuple[bool, bool, dict[str, Any]]:
        try:
            redis_ok = _bus.ping()
            redis_info = {"ok": redis_ok, **_bus.get_config_summary()}
        except (OSError, RuntimeError, ValueError) as exc:
            redis_ok = False
            redis_info = {"ok": False, "error": str(exc)}

        try:
            chroma_hb = _vector.heartbeat()
            chroma_ok = chroma_hb > 0
            chroma_info = {
                "ok": chroma_ok,
                "backend": cfg.adlc_vector_backend,
                "heartbeat": chroma_hb,
                "gotchas_count": _vector.count(),
            }
        except (OSError, RuntimeError, ValueError) as exc:
            chroma_ok = False
            chroma_info = {"ok": False, "backend": cfg.adlc_vector_backend, "error": str(exc)}

        try:
            pg_ok = _db.ping()
            pg_info = {"ok": pg_ok}
        except (OSError, RuntimeError, ValueError) as exc:
            pg_ok = False
            pg_info = {"ok": False, "error": str(exc)}

        proxy_ok = _sandbox.ping_proxy()
        proxy_info: dict[str, Any] = {"ok": proxy_ok}
        if proxy_ok:
            proxy_info["active_ephemeral_sandboxes"] = _sandbox.count_active_sandboxes()

        gateway_status = _maas.probe_gateway()
        gateway_ok = bool(gateway_status.get("ok", False))
        api_key_configured = bool(gateway_status.get("api_key_configured", False))

        core_ok = redis_ok and chroma_ok and pg_ok and proxy_ok
        payload = {
            "status": "healthy" if (core_ok and gateway_ok) else ("degraded" if core_ok else "unhealthy"),
            "version": "3.3.0",
            "vector_backend": cfg.adlc_vector_backend,
            "policy_version": _policy.version,
            "rbac_enforced": True,
            "redis": redis_info,
            "chroma": chroma_info,
            "vector_memory": chroma_info,
            "postgres": pg_info,
            "docker_proxy": proxy_info,
            "llm_gateway": gateway_status,
            "cliproxy": gateway_status,
            "nine_router": gateway_status,
            "maas_heterogeneity": _maas.verify_heterogeneity(),
        }
        is_ready = core_ok and (gateway_ok or not api_key_configured)
        return is_ready, core_ok, payload

    @application.get("/health")
    def health() -> dict[str, Any]:
        is_ready, _, payload = _compute_readiness()
        if not is_ready:
            raise HTTPException(status_code=503, detail=payload)
        return payload

    @application.get("/readyz", dependencies=[Depends(auth_any)])
    def readyz() -> dict[str, Any]:
        is_ready, _, payload = _compute_readiness()
        if not is_ready:
            raise HTTPException(status_code=503, detail=payload)
        return payload

    # --- Protected Observability & Overview ---
    @application.get("/ui/overview", dependencies=[Depends(auth_any)])
    def ui_overview() -> dict[str, Any]:
        return _db.get_overview_tables()

    @application.get("/metrics", response_class=PlainTextResponse, dependencies=[Depends(auth_any)])
    def metrics() -> str:
        return _db.get_prometheus_metrics()

    # --- Runs & PDCA ---
    @application.post("/runs", dependencies=[Depends(auth_worker)])
    def create_run(req: CreateRunReq) -> dict[str, Any]:
        _db.create_run(
            run_id=req.run_id,
            goal_description=req.goal_description,
            route_mode=req.route_mode,
            policy_version=_policy.version,
        )
        return {"run_id": req.run_id, "status": "RUNNING", "policy_version": _policy.version}

    @application.post("/runs/{run_id}/complete", dependencies=[Depends(auth_worker)])
    def complete_run(run_id: str, req: CompleteRunReq) -> dict[str, Any]:
        _db.update_run_completion(
            run_id=run_id,
            status=req.status,
            total_tokens=req.total_tokens,
            estimated_cost_usd=req.estimated_cost_usd,
            cycle_time_sec=req.cycle_time_sec,
        )
        return {"run_id": run_id, "status": req.status}

    @application.post("/pdca/metrics", dependencies=[Depends(auth_worker)])
    def record_pdca(req: PDCAMetricReq) -> dict[str, Any]:
        mid = _db.record_pdca_metric(
            run_id=req.run_id,
            sprint_name=req.sprint_name,
            error_rate=req.error_rate,
            reduction_pct=req.reduction_pct,
            automation_rate=req.automation_rate,
            decision_accuracy_pct=req.decision_accuracy_pct,
            adaptation_time_sec=req.adaptation_time_sec,
            cost_per_accepted_change_usd=req.cost_per_accepted_change_usd,
        )
        return {"metric_id": mid, "run_id": req.run_id}

    # --- Memory Fabric: ChromaDB 3-Tier Federated R7-Scoped Gotchas ---
    @application.post("/memory/gotchas", dependencies=[Depends(auth_worker)])
    def upsert_gotcha(req: GotchaReq) -> dict[str, Any]:
        _vector.upsert_gotcha(
            gotcha_id=req.gotcha_id,
            title=req.title,
            content=req.content,
            category=req.category,
            severity=req.severity,
            source_run=req.source_run,
            scope_domains=req.scope_domains,
            reason=req.reason,
            exception=req.exception,
            active=req.active,
            tier=req.tier,
            project_id=req.project_id,
            stack_tags=req.stack_tags,
            last_hit_at=req.last_hit_at,
            false_positive_count=req.false_positive_count,
        )
        return {"upserted": req.gotcha_id, "tier": req.tier, "total_count": _vector.count()}

    @application.post("/memory/gotchas/query", dependencies=[Depends(auth_any)])
    def query_gotchas(req: GotchaQueryReq) -> dict[str, Any]:
        hygiene = _policy.gotcha_hygiene_config
        min_sim = req.min_similarity if req.min_similarity is not None else float(hygiene.get("min_similarity", 0.25))
        return {
            "results": _vector.query(
                req.query,
                top_k=req.top_k,
                domain=req.domain,
                min_similarity=min_sim if req.domain else 0.0,
                project_id=req.project_id,
                stack_tags=req.stack_tags,
            )
        }

    @application.get("/memory/gotchas/audit", dependencies=[Depends(auth_any)])
    def audit_gotchas() -> dict[str, Any]:
        return _vector.audit_gotchas()

    # --- Memory Fabric: Postgres AST Code Graph ---
    @application.post("/memory/ast/index", dependencies=[Depends(auth_worker)])
    def index_ast(req: ASTIndexReq) -> dict[str, Any]:
        return _db.index_python_sources(req.repo_name, req.files)

    @application.get("/memory/ast/blast-radius", dependencies=[Depends(auth_any)])
    def get_blast_radius(repo_name: str, target_symbol: str) -> dict[str, Any]:
        return _db.query_blast_radius(repo_name, target_symbol)

    # --- Event Bus: Redis Streams Shared Board ---
    @application.post("/board/publish", dependencies=[Depends(auth_worker)])
    def board_publish(req: BoardPublishReq) -> dict[str, str]:
        msg_id = _bus.publish_event(
            run_id=req.run_id,
            actor=req.actor,
            event_type=req.event_type,
            payload=req.payload,
            stream=req.stream,
        )
        return {"msg_id": msg_id}

    @application.post("/board/read", dependencies=[Depends(auth_any)])
    def board_read(req: BoardReadReq) -> dict[str, Any]:
        items = _bus.read_group(group=req.group, consumer=req.consumer, count=req.count, stream=req.stream)
        acked = 0
        if req.ack and items:
            acked = _bus.ack(req.group, [i["id"] for i in items], stream=req.stream)
        return {"items": items, "acked": acked}

    # --- 4-Stage TeamDecisionEngine & Autonomy ---
    @application.post("/decision/evaluate", dependencies=[Depends(auth_worker)])
    def evaluate_decision(req: DecisionRequest) -> dict[str, Any]:
        res = _decision.evaluate(req)
        return res.model_dump()

    @application.get("/decision/records/{run_id}", dependencies=[Depends(auth_any)])
    def list_decisions(run_id: str) -> dict[str, Any]:
        return {"records": _db.get_debate_records(run_id)}

    @application.post("/autonomy/record", dependencies=[Depends(auth_admin)])
    def record_autonomy(req: AutonomyOutcomeReq) -> dict[str, Any]:
        cfg_ea = _policy.earned_autonomy_config
        return _db.upsert_autonomy_outcome(
            domain_key=req.domain_key,
            model_version=req.model_version,
            human_override=req.human_override,
            max_override_rate=float(cfg_ea["max_override_rate"]),
            min_sample_size=int(cfg_ea["min_sample_size"]),
            ttl_days=int(cfg_ea["grant_ttl_days"]),
            demote_on_model_change=bool(cfg_ea["demote_on_model_change"]),
        )

    @application.post("/autonomy/promote", dependencies=[Depends(auth_admin)])
    def promote_autonomy(req: AutonomyPromoteReq) -> dict[str, Any]:
        cfg_ea = _policy.earned_autonomy_config
        res = _db.promote_autonomy_grant(
            domain_key=req.domain_key,
            model_version=req.model_version,
            evidence=req.evidence,
            ttl_days=int(cfg_ea["grant_ttl_days"]),
        )
        _bus.publish_event(
            run_id="autonomy-governance",
            actor="autonomy_monitor",
            event_type="autonomy.promoted",
            payload=res,
        )
        return res

    # --- ADLC 2.1 Ceiling Registry (IMPOSSIBLE.md) ---
    @application.post("/ceilings", dependencies=[Depends(auth_worker)])
    def create_ceiling(req: CeilingCreateReq) -> dict[str, Any]:
        cid = _db.record_ceiling(
            run_id=req.run_id,
            domain_key=req.domain_key,
            title=req.title,
            diagnosis=req.diagnosis,
            model_version=req.model_version,
            failing_check=req.failing_check,
            observed_output=req.observed_output,
            next_try_hint=req.next_try_hint,
        )
        return {"ceiling_id": cid, "status": "OPEN"}

    @application.get("/ceilings", dependencies=[Depends(auth_any)])
    def get_ceilings(
        run_id: str | None = None,
        status: str | None = None,
        domain_key: str | None = None,
    ) -> dict[str, Any]:
        return {"ceilings": _db.list_ceilings(run_id=run_id, status=status, domain_key=domain_key)}

    @application.post("/ceilings/{ceiling_id}/solve", dependencies=[Depends(auth_worker)])
    def solve_ceiling(ceiling_id: int, req: CeilingSolveReq) -> dict[str, Any]:
        row = _db.mark_ceiling_solved(
            ceiling_id=ceiling_id,
            solved_by_model=req.solved_by_model,
            resolution_note=req.resolution_note,
        )
        if not row:
            raise HTTPException(status_code=404, detail=f"Ceiling {ceiling_id} not found")
        return row

    # --- Hardened Sandbox Runner (Volume Subpath Isolation + Verifier :ro Guard) ---
    @application.post("/sandbox/exec")
    def sandbox_exec(
        req: SandboxExecReq,
        principal: Annotated[AuthPrincipal, Depends(auth_any)],
    ) -> dict[str, Any]:
        enforce_verifier_readonly(principal, req.workspace_mode)
        if req.files:
            if principal.role == ROLE_VERIFIER:
                raise HTTPException(
                    status_code=403,
                    detail="Role 'verifier' cannot mutate workspace files during read-only execution.",
                )
            try:
                _sandbox.prepare_workspace_files(req.run_id, req.files)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        res = _sandbox.run_command(
            run_id=req.run_id,
            command=req.command,
            workspace_mode=req.workspace_mode,
            timeout_sec=req.timeout_sec,
            actor=req.actor,
            use_none_network=req.use_none_network,
        )
        return res.model_dump()

    @application.post("/sandbox/loop", dependencies=[Depends(auth_worker)])
    def sandbox_loop(req: SandboxLoopReq) -> dict[str, Any]:
        if req.files:
            try:
                _sandbox.prepare_workspace_files(req.run_id, req.files)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        res = _sandbox.run_with_circuit_breaker(
            run_id=req.run_id,
            command=req.command,
            max_retries=req.max_retries,
            timeout_sec=req.timeout_sec,
            domain_key=req.domain_key,
            model_version=req.model_version,
        )
        return res.model_dump()

    # --- Dynamic DAG Planner & 9Router MaaS Gateway (With Runtime Budget Guard) ---
    @application.post("/dag/plan", dependencies=[Depends(auth_worker)])
    def plan_dag(req: DAGPlanReq) -> dict[str, Any]:
        spec_report: dict[str, Any] | None = None
        if req.enforce_spec_gate:
            spec_report = _spec_gate.review_spec(
                run_id="dag-precheck",
                spec_markdown=req.spec_markdown or "",
                use_llm=False,
            )
            if not spec_report["passed"]:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "SPEC_GATE_NOT_READY",
                        "readiness_score": spec_report["readiness_score"],
                        "missing_sections": spec_report["missing_sections"],
                        "ambiguous_terms": spec_report["ambiguous_terms"],
                    },
                )

        gotcha_ids: list[str] = []
        if req.inject_gotchas:
            min_sim = float(_policy.gotcha_hygiene_config.get("min_similarity", 0.25)) if req.domain else 0.0
            query_kwargs: dict[str, Any] = {"top_k": 3, "domain": req.domain, "min_similarity": min_sim}
            if req.project_id is not None:
                query_kwargs["project_id"] = req.project_id
            if req.stack_tags is not None:
                query_kwargs["stack_tags"] = req.stack_tags
            matches = _vector.query(req.goal, **query_kwargs)
            gotcha_ids = [m["gotcha_id"] for m in matches]
        try:
            plan = _dag.synthesize(
                req.goal,
                gotcha_ids=gotcha_ids,
                custom_nodes=req.custom_nodes,
                domain=req.domain,
                repo_structure=req.repo_structure,
            ).model_dump()
            if spec_report is not None:
                plan["spec_gate"] = spec_report
            return plan
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/maas/route", dependencies=[Depends(auth_any)])
    def route_maas(req: MaaSRouteReq) -> dict[str, Any]:
        return _maas.route(req.task_kind, req.tokens_in, req.tokens_out).model_dump()

    @application.get("/maas/budget/{run_id}", dependencies=[Depends(auth_any)])
    def get_run_budget(run_id: str) -> dict[str, Any]:
        hv = _policy.hard_veto_config
        fin = _policy.finops_config
        usage = _bus.get_run_budget_usage(run_id)
        return _maas.evaluate_budget_state(
            usage=usage,
            base_max_usd=float(hv["max_run_budget_usd"]),
            base_max_tokens=int(hv["max_run_tokens"]),
            soft_downgrade_ratio=float(fin.get("soft_downgrade_ratio", 0.80)),
            hard_stop_ratio=float(fin.get("hard_stop_ratio", 1.00)),
        )

    @application.post("/maas/complete", dependencies=[Depends(auth_worker)])
    def complete_maas(req: MaaSCompleteReq) -> dict[str, Any]:
        hv = _policy.hard_veto_config
        fin = _policy.finops_config
        hitl = _policy.hitl_config

        # 1. ADLC 2.2 Runtime FinOps Budget Guard: 80% graceful downgrade -> 100% hard stop + Tier 3 HITL ticket
        usage = _bus.get_run_budget_usage(req.run_id)
        budget_state = _maas.evaluate_budget_state(
            usage=usage,
            base_max_usd=float(hv["max_run_budget_usd"]),
            base_max_tokens=int(hv["max_run_tokens"]),
            soft_downgrade_ratio=float(fin.get("soft_downgrade_ratio", 0.80)),
            hard_stop_ratio=float(fin.get("hard_stop_ratio", 1.00)),
        )
        if budget_state["hard_stopped"]:
            approval_id = f"hitl-budget-{uuid.uuid4().hex[:10]}"
            approval_row = _db.create_human_approval(
                approval_id=approval_id,
                run_id=req.run_id,
                approval_type="budget_topup",
                domain_key="finops_budget",
                diff_sha256="",
                summary=(
                    f"Run {req.run_id} reached 100% budget cap "
                    f"(${budget_state['cost_usd_used']}/${budget_state['effective_usd_cap']}, "
                    f"{budget_state['tokens_used']}/{budget_state['effective_tokens_cap']} tokens)"
                ),
                payload={
                    "budget_state": budget_state,
                    "requested_topup_usd": float(hitl.get("default_budget_topup_usd", 2.00)),
                    "requested_topup_tokens": int(hitl.get("default_budget_topup_tokens", 100000)),
                },
                ttl_hours=int(hitl.get("approval_ttl_hours", 24)),
            )
            _bus.publish_event(
                run_id=req.run_id,
                actor="finops_budget_guard",
                event_type="budget.hard_stopped",
                payload={"approval_id": approval_id, "budget_state": budget_state},
            )
            raise HTTPException(
                status_code=429,
                detail={
                    "code": "BUDGET_EXCEEDED_TIER3_HITL",
                    "approval_id": approval_id,
                    "approval": _serialize_row(approval_row),
                    "budget_state": budget_state,
                },
            )

        effective_role = req.role
        graceful_downgraded = False
        if budget_state["graceful_downgrade"] and req.role != "code_small":
            effective_role = "code_small"
            graceful_downgraded = True

        # 2. ADLC 2.2 Security Fix: redact PII/secrets across system_prompt, user_prompt, AND messages[]
        sys_red = PIIRedactor.redact(req.system_prompt)
        usr_red = PIIRedactor.redact(req.user_prompt)
        msgs_red, msgs_types, msgs_cnt = PIIRedactor.redact_messages(req.messages)

        total_in_redactions = sys_red.redaction_count + usr_red.redaction_count + msgs_cnt
        detected_in_types = list(dict.fromkeys(sys_red.detected_types + usr_red.detected_types + msgs_types))
        if total_in_redactions > 0:
            _db.record_pii_audit(
                run_id=req.run_id,
                actor=f"maas_{effective_role}",
                action="llm_input_redaction",
                pii_types_detected=detected_in_types,
                redacted=True,
                reason=(
                    f"Redacted {total_in_redactions} PII/secret item(s) across system/user/messages before LLM dispatch"
                ),
            )

        res = _maas.complete_sync(
            role=effective_role,
            system_prompt=sys_red.redacted_text,
            user_prompt=usr_red.redacted_text,
            max_tokens=req.max_tokens,
            run_id=req.run_id,
            messages=msgs_red,
        )

        # 3. Record atomic FinOps spend immediately after completion
        updated_usage = _bus.add_run_budget_usage(
            run_id=req.run_id,
            tokens=int(res["tokens_in"]) + int(res["tokens_out"]),
            cost_usd=float(res["cost_usd"]),
        )

        out_redacted = PIIRedactor.redact(res["content"])
        if out_redacted.redaction_count > 0:
            _db.record_pii_audit(
                run_id=req.run_id,
                actor=f"maas_{effective_role}",
                action="llm_output_redaction",
                pii_types_detected=out_redacted.detected_types,
                redacted=True,
                reason="Redacted PII from LLM completion",
            )
        _db.record_trace(
            trace_id=req.run_id,
            span_id=f"sp-{uuid.uuid4().hex[:12]}",
            run_id=req.run_id,
            agent_role=effective_role,
            model_id=res["model_id"],
            action_name=req.action_name,
            status="OK",
            tokens_in=res["tokens_in"],
            tokens_out=res["tokens_out"],
            cost_usd=res["cost_usd"],
            latency_ms=res["latency_ms"],
            attributes={
                "gateway": res.get("gateway", _maas.gateway_name),
                "cpa_trace_id": res.get("cpa_trace_id"),
                "mode": res["mode"],
                "requested_role": req.role,
                "effective_role": effective_role,
                "graceful_downgraded": graceful_downgraded,
                "cached_tokens": res.get("cached_tokens", 0),
                "cache_prefix_changed": res.get("cache_prefix_changed", False),
                "r2_token_budget_warning": res.get("r2_token_budget_warning", False),
                "input_pii_redacted": total_in_redactions > 0,
                "retries_used": res.get("retries_used", 0),
                "fallback_used": res.get("fallback_used", False),
            },
        )
        res["content"] = out_redacted.redacted_text
        res["input_pii_redacted"] = total_in_redactions > 0
        res["input_pii_types"] = detected_in_types
        res["requested_role"] = req.role
        res["effective_role"] = effective_role
        res["graceful_downgraded"] = graceful_downgraded
        res["budget_usage"] = updated_usage
        if req.project_id:
            res["project_budget_usage"] = _bus.add_project_budget_usage(
                project_id=req.project_id,
                tokens=int(res["tokens_in"]) + int(res["tokens_out"]),
                cost_usd=float(res["cost_usd"]),
            )
        return res

    @application.post("/supervisor/review", dependencies=[Depends(auth_worker)])
    def supervisor_review(req: SupervisorReviewReq) -> dict[str, Any]:
        cfg_sup = _policy.supervisor_config
        if not cfg_sup.get("enabled", True):
            return {"skipped": True, "reason": "supervisor_disabled", "tokens_in": 0, "tokens_out": 0, "cost_usd": 0.0}
        res = _maas.supervisor_review(
            run_id=req.run_id,
            goal=req.goal,
            summary=req.summary,
            has_changes=req.has_changes,
            tool_calls=req.tool_calls,
            diff_summary=req.diff_summary,
            min_tool_calls=int(cfg_sup.get("min_tool_calls", 6)),
        )
        if not res.get("skipped"):
            _bus.publish_event(
                run_id=req.run_id,
                actor="lightweight_supervisor",
                event_type="supervisor.reviewed",
                payload=res,
            )
        return res

    # --- ADLC 2.2 Closed-Loop HITL Approvals (Anti-TOCTOU + Fail-Closed TTL + Auto-Gotcha) ---
    @application.get("/hitl/pending", dependencies=[Depends(auth_any)])
    def list_hitl_approvals(
        status: str | None = "PENDING",
        run_id: str | None = None,
    ) -> dict[str, Any]:
        rows = _db.list_human_approvals(status=status, run_id=run_id)
        return {"approvals": [_serialize_row(r) for r in rows]}

    @application.get("/hitl/{approval_id}", dependencies=[Depends(auth_any)])
    def get_hitl_approval(approval_id: str) -> dict[str, Any]:
        row = _db.get_human_approval(approval_id)
        if not row:
            raise HTTPException(status_code=404, detail=f"Approval {approval_id} not found")
        return _serialize_row(row)

    @application.post("/hitl/{approval_id}/resolve", dependencies=[Depends(auth_admin)])
    def resolve_hitl_approval(approval_id: str, req: HITLResolveReq) -> dict[str, Any]:
        decision_norm = req.decision.strip().upper()
        if decision_norm not in ("APPROVED", "REJECTED"):
            raise HTTPException(status_code=400, detail="decision must be 'APPROVED' or 'REJECTED'")

        existing = _db.get_human_approval(approval_id)
        if not existing:
            raise HTTPException(status_code=404, detail=f"Approval {approval_id} not found")
        if existing["status"] == "EXPIRED":
            raise HTTPException(status_code=410, detail={"code": "APPROVAL_TTL_EXPIRED", "approval_id": approval_id})
        if existing["status"] != "PENDING":
            raise HTTPException(
                status_code=409, detail={"code": "APPROVAL_ALREADY_RESOLVED", "status": existing["status"]}
            )

        hitl_cfg = _policy.hitl_config
        auto_gotcha_id: str | None = None
        if decision_norm == "REJECTED" and hitl_cfg.get("auto_gotcha_on_reject", True):
            auto_gotcha_id = f"GOTCHA-HITL-{approval_id[-8:].upper()}"

        outcome, updated = _db.resolve_human_approval(
            approval_id=approval_id,
            decision=decision_norm,
            approver_id=req.approver_id,
            rationale=req.rationale,
            expected_diff_sha256=req.expected_diff_sha256,
            auto_gotcha_id=auto_gotcha_id,
        )
        if outcome == "NOT_FOUND":
            raise HTTPException(status_code=404, detail=f"Approval {approval_id} not found")
        if outcome == "EXPIRED":
            raise HTTPException(status_code=410, detail={"code": "APPROVAL_TTL_EXPIRED", "approval_id": approval_id})
        if outcome in ("DIFF_MISMATCH", "DIFF_REQUIRED"):
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "DIFF_SHA256_MISMATCH_TOCTOU",
                    "approval_id": approval_id,
                    "reason": "Code or decision payload changed since approval request (TOCTOU guard).",
                },
            )
        if outcome != "OK" or updated is None:
            raise HTTPException(status_code=409, detail={"code": "APPROVAL_ALREADY_RESOLVED", "outcome": outcome})

        side_effects: dict[str, Any] = {}
        run_id = str(updated["run_id"])
        domain_key = str(updated.get("domain_key") or "general")

        if decision_norm == "APPROVED":
            if updated.get("approval_type") == "budget_topup":
                extra_usd = (
                    req.topup_usd
                    if req.topup_usd is not None
                    else float(hitl_cfg.get("default_budget_topup_usd", 2.00))
                )
                extra_tokens = (
                    req.topup_tokens
                    if req.topup_tokens is not None
                    else int(hitl_cfg.get("default_budget_topup_tokens", 100000))
                )
                side_effects["budget_usage"] = _bus.grant_run_budget_topup(
                    run_id=run_id,
                    extra_tokens=extra_tokens,
                    extra_usd=extra_usd,
                )
            _bus.publish_event(
                run_id=run_id,
                actor=f"human_admin:{req.approver_id}",
                event_type="hitl.approved",
                payload={"approval_id": approval_id, "approval_type": updated.get("approval_type"), **side_effects},
            )
        else:
            # Closed-Loop Learning: REJECT -> auto-create R7 Scoped Gotcha + record Earned Autonomy override
            if auto_gotcha_id:
                _vector.upsert_gotcha(
                    gotcha_id=auto_gotcha_id,
                    title=f"Human Override Guard ({domain_key})",
                    content=f"Human reviewer ({req.approver_id}) rejected Tier-3 proposal on '{domain_key}': {req.rationale}",
                    category="hitl_override",
                    severity="high",
                    source_run=run_id,
                    scope_domains=domain_key,
                    reason=req.rationale,
                    exception="Requires explicit human_admin sign-off if deviating from reviewer constraint",
                    active=True,
                )
                side_effects["auto_gotcha_id"] = auto_gotcha_id

            cfg_ea = _policy.earned_autonomy_config
            side_effects["autonomy_grant"] = _db.upsert_autonomy_outcome(
                domain_key=domain_key,
                model_version=req.model_version,
                human_override=True,
                max_override_rate=float(cfg_ea["max_override_rate"]),
                min_sample_size=int(cfg_ea["min_sample_size"]),
                ttl_days=int(cfg_ea["grant_ttl_days"]),
                demote_on_model_change=bool(cfg_ea["demote_on_model_change"]),
            )
            _bus.publish_event(
                run_id=run_id,
                actor=f"human_admin:{req.approver_id}",
                event_type="hitl.rejected",
                payload={"approval_id": approval_id, "rationale": req.rationale, **side_effects},
            )

        # ADLC 3.0: Non-blocking Rubber-Stamp Advisory Telemetry
        created_at_val = updated.get("created_at") or existing.get("created_at")
        review_duration_sec: float | None = None
        rubber_stamp_warning = False
        if created_at_val is not None:
            try:
                created_dt = (
                    datetime.fromisoformat(created_at_val) if isinstance(created_at_val, str) else created_at_val
                )
                if created_dt.tzinfo is None:
                    created_dt = created_dt.replace(tzinfo=UTC)
                review_duration_sec = round(max(0.0, (datetime.now(UTC) - created_dt).total_seconds()), 2)
                if decision_norm == "APPROVED" and review_duration_sec < 5.0:
                    rubber_stamp_warning = True
            except (TypeError, ValueError):
                review_duration_sec = None
        side_effects["review_telemetry"] = {
            "review_duration_sec": review_duration_sec,
            "rubber_stamp_warning": rubber_stamp_warning,
            "advisory_only": True,
        }

        if hasattr(_db, "resolve_work_order_hitl"):
            wo_updated = _db.resolve_work_order_hitl(
                hitl_approval_id=approval_id,
                decision=decision_norm,
                requeue_feedback=(req.rationale if (decision_norm == "REJECTED" and req.requeue_on_reject) else None),
            )
            if wo_updated:
                side_effects["work_order"] = _serialize_row(wo_updated)
                _bus.publish_event(
                    run_id=run_id,
                    actor=f"human_admin:{req.approver_id}",
                    event_type=f"work_order.{wo_updated['status'].lower()}",
                    payload={
                        "order_id": wo_updated["order_id"],
                        "approval_id": approval_id,
                        "status": wo_updated["status"],
                    },
                )

        return {"approval": _serialize_row(updated), "side_effects": side_effects}

    @application.get("/hitl/{approval_id}/topology", dependencies=[Depends(auth_any)])
    def get_hitl_topology(approval_id: str) -> dict[str, Any]:
        """ADLC 3.0 Topology-First HITL: impact map + 3 Proof-of-Understanding questions (no raw diff fatigue)."""
        row = _db.get_human_approval(approval_id)
        if not row:
            raise HTTPException(status_code=404, detail=f"Approval {approval_id} not found")
        payload = row.get("payload_json") or {}
        domain_key = str(row.get("domain_key") or "general")
        blast = payload.get("blast_radius") or {}
        affected_nodes = int(blast.get("affected_nodes", 0)) if isinstance(blast, dict) else 0
        questions = [
            f"Nếu database/gateway timeout trong luồng '{domain_key}', thay đổi này có đảm bảo idempotency và không làm hỏng dữ liệu không?",
            f"Phạm vi ảnh hưởng AST ({affected_nodes} node) có đụng vào dữ liệu PII (NĐ 13) hoặc phân quyền RBAC/RLS không?",
            "Nếu phải rollback khẩn cấp sau khi merge, đường lùi (alembic downgrade / feature flag) đã được kiểm chứng 2 chiều chưa?",
        ]
        return {
            "approval_id": approval_id,
            "run_id": row.get("run_id"),
            "domain_key": domain_key,
            "status": row.get("status"),
            "diff_sha256": row.get("diff_sha256"),
            "summary": row.get("summary"),
            "impact_topology": {
                "blast_radius": blast,
                "approval_type": row.get("approval_type"),
                "mutation_verdict": payload.get("mutation_verdict", "NOT_RUN"),
                "contract_parity_passed": payload.get("contract_parity_passed", True),
            },
            "proof_of_understanding_questions": questions,
        }

    # --- ADLC 2.2 0-Token Contract-to-UI Parity Verifier ---
    @application.post("/verify/contract-parity", dependencies=[Depends(auth_any)])
    def verify_contract_parity(req: ContractParityReq) -> dict[str, Any]:
        return check_contract_ui_parity(
            backend_code=req.backend_code,
            openapi_markdown=req.openapi_markdown,
            frontend_js=req.frontend_js,
            ui_optional_paths=set(req.ui_optional_paths) if req.ui_optional_paths else None,
        )

    @application.get("/maas/models", dependencies=[Depends(auth_any)])
    def list_maas_models() -> dict[str, Any]:
        return _maas.discover_models()

    @application.post("/pii/mask-phone", dependencies=[Depends(auth_any)])
    def mask_phone(phone: str) -> dict[str, str]:
        return {"masked": PIIRedactor.mask_phone_overview(phone)}

    # --- ADLC 2.4: Stateless Goldfish Spec Gate ---
    @application.post("/spec/review", dependencies=[Depends(auth_worker)])
    def review_spec(req: SpecReviewReq) -> dict[str, Any]:
        report = _spec_gate.review_spec(
            run_id=req.run_id,
            spec_markdown=req.spec_markdown,
            use_llm=req.use_llm,
            min_readiness_score=req.min_readiness_score,
        )
        _bus.publish_event(
            run_id=req.run_id,
            actor="goldfish_spec_gate",
            event_type="spec.reviewed",
            payload={
                "spec_sha256": report["spec_sha256"],
                "readiness_score": report["readiness_score"],
                "comprehension_verdict": report["comprehension_verdict"],
                "passed": report["passed"],
                "mode": report["mode"],
            },
        )
        return report

    # --- ADLC 2.4: 3-Tier Federated Knowledge Promotion & Decay ---
    @application.post("/memory/gotchas/{gotcha_id}/promote", dependencies=[Depends(auth_admin)])
    def promote_gotcha(gotcha_id: str, req: GotchaPromoteReq) -> dict[str, Any]:
        try:
            promoted = _vector.anonymize_and_promote_gotcha(
                gotcha_id=gotcha_id,
                target_tier=req.target_tier,
                stack_tags=req.stack_tags,
                redact_terms=req.redact_terms,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if promoted is None:
            raise HTTPException(status_code=404, detail=f"Gotcha {gotcha_id} not found")
        _bus.publish_event(
            run_id="knowledge-governance",
            actor="human_admin",
            event_type="gotcha.promoted",
            payload=promoted,
        )
        return promoted

    @application.post("/memory/gotchas/decay", dependencies=[Depends(auth_admin)])
    def decay_gotchas(req: GotchaDecayReq) -> dict[str, Any]:
        return _vector.run_knowledge_decay(
            stale_days=req.stale_days,
            max_false_positives=req.max_false_positives,
        )

    # --- ADLC 2.4: Self-Improvement Observability & Shadow A/B Audit ---
    @application.post("/learning/gotcha-outcome", dependencies=[Depends(auth_worker)])
    def record_gotcha_outcome(req: GotchaOutcomeReq) -> dict[str, Any]:
        try:
            event_id = _db.record_gotcha_outcome(
                gotcha_id=req.gotcha_id,
                project_id=req.project_id,
                run_id=req.run_id,
                outcome=req.outcome,
                notes=req.notes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"event_id": event_id, "gotcha_id": req.gotcha_id, "outcome": req.outcome.upper()}

    @application.post("/learning/snapshots", dependencies=[Depends(auth_worker)])
    def record_learning_snapshot(req: LearningSnapshotReq) -> dict[str, Any]:
        snapshot_id = _db.record_learning_snapshot(
            project_id=req.project_id,
            sprint_name=req.sprint_name,
            first_pass_gate_rate=req.first_pass_gate_rate,
            repeat_defect_rate=req.repeat_defect_rate,
            mean_sandbox_retries=req.mean_sandbox_retries,
            goldfish_early_catch_rate=req.goldfish_early_catch_rate,
            cpac_usd=req.cpac_usd,
            hitl_reject_rate=req.hitl_reject_rate,
            is_shadow_baseline=req.is_shadow_baseline,
        )
        return {"snapshot_id": snapshot_id, "project_id": req.project_id, "sprint_name": req.sprint_name}

    @application.get("/metrics/improvement", dependencies=[Depends(auth_any)])
    def get_improvement_metrics(project_id: str | None = None) -> dict[str, Any]:
        return _db.get_improvement_metrics(project_id=project_id)

    # --- ADLC 2.4: 0-Token Spec-to-Code Drift Verifier & Multi-Project FinOps ---
    @application.post("/verify/spec-drift", dependencies=[Depends(auth_any)])
    def verify_spec_drift(req: SpecDriftReq) -> dict[str, Any]:
        return check_spec_to_code_drift(
            spec_markdown=req.spec_markdown,
            backend_code=req.backend_code,
            repo_files=req.repo_files,
        )

    @application.get("/projects/{project_id}/budget", dependencies=[Depends(auth_any)])
    def get_project_budget(project_id: str) -> dict[str, Any]:
        return _bus.get_project_budget_usage(project_id)

    # --- ADLC 2.5: Externalized Harness State ---
    @application.put("/runs/{run_id}/harness-state", dependencies=[Depends(auth_worker)])
    def put_run_harness_state(run_id: str, req: HarnessStateReq) -> dict[str, Any]:
        return _db.set_run_harness_state(
            run_id=run_id,
            project_id=req.project_id,
            invariants=req.invariants,
            allowed_paths=req.allowed_paths,
        )

    @application.get("/runs/{run_id}/harness-state", dependencies=[Depends(auth_any)])
    def get_run_harness_state(run_id: str) -> dict[str, Any]:
        st = _db.get_run_harness_state(run_id)
        if not st:
            raise HTTPException(status_code=404, detail=f"Run {run_id} not found")
        return st

    # --- ADLC 2.6: Reverse-Spec Archaeology (0-Token Git Forensics & Brownfield Dossier) ---
    @application.post("/archaeology/scan", dependencies=[Depends(auth_worker)])
    def scan_archaeology(req: ArchaeologyScanReq) -> dict[str, Any]:
        if req.raw_git_log is not None:
            parsed = parse_git_numstat_log(
                req.raw_git_log,
                max_files_per_commit=req.max_files_per_commit,
                min_shared_fixes=req.min_shared_fixes,
                min_co_change_ratio=req.min_co_change_ratio,
            )
        elif req.repo_path:
            try:
                parsed = scan_git_repository_archaeology(
                    req.repo_path,
                    max_commits=req.max_commits,
                    max_files_per_commit=req.max_files_per_commit,
                    min_shared_fixes=req.min_shared_fixes,
                    min_co_change_ratio=req.min_co_change_ratio,
                )
            except (ValueError, RuntimeError) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            raise HTTPException(status_code=400, detail="Either raw_git_log or repo_path is required")

        saved = _db.save_archaeology_scan(
            project_id=req.project_id,
            signals=parsed["signals"],
            implicit_edges=parsed["implicit_edges"],
        )
        return {**parsed, **saved}

    @application.post("/archaeology/runtime-errors", dependencies=[Depends(auth_worker)])
    def ingest_runtime_error(req: RuntimeErrorIngestReq) -> dict[str, Any]:
        clean_sig = PIIRedactor.redact(req.error_signature).redacted_text
        bid = _db.record_prod_error_binding(
            project_id=req.project_id,
            file_path=req.file_path,
            error_signature=clean_sig,
            occurrences_90d=req.occurrences_90d,
        )
        return {"binding_id": bid, "error_signature": clean_sig}

    @application.post("/archaeology/dossier", dependencies=[Depends(auth_any)])
    def get_archaeology_dossier(req: ArchaeologyDossierReq) -> dict[str, Any]:
        arch = _db.get_project_archaeology(req.project_id)
        return build_preflight_dossier(
            target_files=req.target_files,
            signals=arch["signals"],
            implicit_edges=arch["implicit_edges"],
            prod_errors=arch["prod_errors"],
            max_chars=req.max_chars,
        )

    # --- ADLC 2.6: 0-Token Lightweight Mutation Testing Gate ---
    @application.post("/verify/mutation-gate", dependencies=[Depends(auth_any)])
    def verify_mutation_gate(req: MutationGateReq) -> dict[str, Any]:
        result = run_lightweight_mutation_gate(
            target_file_path=req.target_file_path,
            source_code=req.source_code,
            test_file_path=req.test_file_path,
            test_code=req.test_code,
            extra_files=req.extra_files,
            changed_lines=set(req.changed_lines) if req.changed_lines else None,
            unified_diff=req.unified_diff,
            critical_lines=set(req.critical_lines) if req.critical_lines else None,
            max_mutants=req.max_mutants,
            min_score=req.min_score,
            waived_mutant_ids=set(req.waived_mutant_ids),
        )
        mid = f"mutrun-{uuid.uuid4().hex[:10]}"
        _db.record_mutation_gate_run(
            mutation_run_id=mid,
            project_id=req.project_id,
            run_id=req.run_id,
            result=result,
        )
        return {"mutation_run_id": mid, **result}

    # --- ADLC 2.8: Tiered Evidence-Only Arbitration Court ---
    @application.post("/arbitration/evaluate", dependencies=[Depends(auth_worker)])
    def evaluate_arbitration(req: EvidenceArbitrationReq) -> dict[str, Any]:
        report = evaluate_evidence_arbitration(
            autonomy_tier=req.autonomy_tier,
            context_payload=req.context_payload,
            existing_test_file=req.existing_test_file,
            existing_test_code=req.existing_test_code,
            proposals=[
                CandidateProposal(
                    author_family=p.author_family,
                    target_file=p.target_file,
                    patched_source=p.patched_source,
                    assumptions=p.assumptions,
                    blast_radius_nodes=p.blast_radius_nodes,
                    diff_lines=p.diff_lines,
                )
                for p in req.proposals
            ],
            attacks=[
                AdversarialAttack(
                    author_family=a.author_family,
                    target_family=a.target_family,
                    test_code=a.test_code,
                    test_file_name=a.test_file_name,
                )
                for a in req.attacks
            ],
            extra_files=req.extra_files,
        )
        sid = f"arb-{uuid.uuid4().hex[:10]}"
        _db.record_arbitration_session(
            session_id=sid,
            project_id=req.project_id,
            run_id=req.run_id,
            report=report,
        )
        return {"session_id": sid, **report}

    # --- ADLC 3.0: Progressive Rule Crystallizer & Dual-Axis Decay ---
    @application.post("/rules/crystallize", dependencies=[Depends(auth_worker)])
    def crystallize_rule(req: RuleCrystallizeReq) -> dict[str, Any]:
        try:
            ver = verify_draft_rule_three_layers(
                engine=req.engine,
                rule_payload=req.rule_payload,
                buggy_code=req.buggy_code,
                fixed_code=req.fixed_code,
                baseline_repo_files=req.baseline_repo_files,
                max_baseline_fp_rate=req.max_baseline_fp_rate,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        rid = req.rule_id or f"rule-{uuid.uuid4().hex[:10]}"
        saved = _db.upsert_crystallized_rule(
            rule_id=rid,
            project_id=req.project_id,
            tier=req.tier,
            source_type=req.source_type,
            source_ref_id=req.source_ref_id,
            engine=ver["engine"],
            rule_payload=req.rule_payload,
            rule_sha256=ver["rule_sha256"],
            status=ver["recommended_status"],
        )
        return {**saved, "verification": ver}

    @application.get("/rules", dependencies=[Depends(auth_any)])
    def list_rules(project_id: str | None = None, status: str | None = None) -> dict[str, Any]:
        statuses = tuple(s.strip().upper() for s in status.split(",") if s.strip()) if status else None
        rows = _db.list_crystallized_rules(project_id=project_id, statuses=statuses)
        return {"rules": [_serialize_row(r) for r in rows]}

    @application.post("/rules/{rule_id}/promote", dependencies=[Depends(auth_admin)])
    def promote_rule(rule_id: str, req: RulePromoteReq) -> dict[str, Any]:
        updated = _db.promote_crystallized_rule(
            rule_id=rule_id,
            target_status=req.target_status.strip().upper(),
            approved_by=req.approved_by,
            target_tier=req.target_tier,
        )
        if not updated:
            raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
        return updated

    @application.post("/rules/{rule_id}/execution", dependencies=[Depends(auth_worker)])
    def record_rule_exec(rule_id: str, req: RuleExecutionReq) -> dict[str, Any]:
        return _db.record_rule_execution(
            rule_id=rule_id,
            run_id=req.run_id,
            verdict=req.verdict.strip().upper(),
            waive_reason=req.waive_reason,
            exec_ms=req.exec_ms,
        )

    @application.post("/rules/decay", dependencies=[Depends(auth_admin)])
    def decay_rules(req: RuleDecayReq) -> dict[str, Any]:
        return _db.run_crystallized_rules_decay(
            min_precision=req.min_precision,
            min_precision_samples=req.min_precision_samples,
            stale_days_threshold=req.stale_days_threshold,
        )

    # --- ADLC 3.1: Phase 0 Discovery & Domain Knowledge Squad ---
    @application.post("/discovery/benchmark", dependencies=[Depends(auth_worker)])
    def discovery_benchmark(req: DiscoveryBenchmarkReq) -> dict[str, Any]:
        res = evaluate_competitor_benchmark(
            project_id=req.project_id,
            product_idea=req.product_idea,
            target_audience=req.target_audience,
            competitors=req.competitors,
            proposed_usps=req.proposed_usps,
            use_llm=req.use_llm,
            maas_gateway=_maas if req.use_llm else None,
            run_id=req.run_id,
        )
        saved = _db.upsert_discovery_artifact(
            project_id=req.project_id,
            artifact_kind="00_COMPETITOR_BENCHMARK",
            status=res["status"],
            readiness_score=res["readiness_score"],
            content_sha256=res["content_sha256"],
            markdown_content=res["markdown"],
            payload=res["payload"],
        )
        return {**res, "stored": _serialize_row(saved)}

    @application.post("/discovery/knowledge-pack", dependencies=[Depends(auth_worker)])
    def discovery_knowledge_pack(req: DiscoveryKnowledgePackReq) -> dict[str, Any]:
        res = evaluate_knowledge_pack(
            project_id=req.project_id,
            domain_name=req.domain_name,
            official_standards=req.official_standards,
            datasets=req.datasets,
            scoring_rubrics=req.scoring_rubrics,
            privacy_profile=req.privacy_profile,
        )
        saved = _db.upsert_discovery_artifact(
            project_id=req.project_id,
            artifact_kind="01_DOMAIN_KNOWLEDGE_PACK",
            status=res["status"],
            readiness_score=res["readiness_score"],
            content_sha256=res["content_sha256"],
            markdown_content=res["markdown"],
            payload=res["payload"],
        )
        return {**res, "stored": _serialize_row(saved)}

    @application.post("/discovery/brief", dependencies=[Depends(auth_worker)])
    def discovery_brief(req: DiscoveryBriefReq) -> dict[str, Any]:
        artifacts_map = _db.get_discovery_artifacts_map(req.project_id)
        res = build_discovery_brief(
            project_id=req.project_id,
            artifacts_by_kind=artifacts_map,
            milestones=req.milestones,
            use_llm=req.use_llm,
            maas_gateway=_maas if req.use_llm else None,
            run_id=req.run_id,
        )
        saved = _db.upsert_discovery_artifact(
            project_id=req.project_id,
            artifact_kind="02_DISCOVERY_BRIEF",
            status=res["status"],
            readiness_score=res["readiness_score"],
            content_sha256=res["content_sha256"],
            markdown_content=res["markdown"],
            payload=res["payload"],
        )
        return {**res, "stored": _serialize_row(saved)}

    @application.get("/discovery/{project_id}", dependencies=[Depends(auth_any)])
    def get_discovery_status(project_id: str, route_mode: str = "full_dag") -> dict[str, Any]:
        rows = _db.list_discovery_artifacts(project_id)
        by_kind = {r["artifact_kind"]: r for r in rows}
        gate = check_phase0_gate(route_mode=route_mode, artifacts_by_kind=by_kind)
        return {
            "project_id": project_id,
            "phase0_gate": gate,
            "artifacts": [_serialize_row(r) for r in rows],
        }

    # --- ADLC 3.2: Pluggable Runner Protocol (Pure Control Plane Brain ↔ External Runners) ---
    @application.get("/maas/models/select", dependencies=[Depends(auth_any)])
    def select_live_proxy_model(
        role: str = "coder",
        requested_model: str | None = None,
        exclude_family: str | None = None,
        force_refresh: bool = False,
        strict_live: bool = False,
    ) -> dict[str, Any]:
        """Select execution + cross-family reviewer model directly from live CLIProxyAPI /v1/models."""
        excl = {f.strip() for f in (exclude_family or "").split(",") if f.strip()} if exclude_family else None
        try:
            return _maas.select_live_model(
                role=role,
                requested_model=requested_model,
                exclude_families=excl,
                force_refresh=force_refresh,
                strict_live=strict_live,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/workers/register", dependencies=[Depends(auth_worker)])
    def register_runner(req: RunnerRegisterReq) -> dict[str, Any]:
        saved = _db.upsert_registered_runner(
            worker_id=req.worker_id,
            runner_type=req.runner_type,
            capabilities=req.capabilities,
            status=req.status.strip().upper(),
            metadata=req.metadata,
        )
        return {"runner": _serialize_row(saved)}

    @application.get("/workers", dependencies=[Depends(auth_any)])
    def list_runners() -> dict[str, Any]:
        rows = _db.list_registered_runners()
        return {"runners": [_serialize_row(r) for r in rows]}

    def _persist_skill_proposals(project_id: str, proposals: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not proposals or not hasattr(_db, "upsert_skill_proposal"):
            return []
        stored: list[dict[str, Any]] = []
        for cand in proposals:
            action = str(cand.get("recommended_action") or "REQUIRE_HITL_APPROVAL")
            if action == "BLOCKED_SECURITY":
                st = "BLOCKED"
            elif action == "AUTO_ADOPT_SHADOW":
                st = "SHADOW"
            else:
                st = "PROPOSED"
            pid = f"skp-{uuid.uuid4().hex[:10]}"
            row = _db.upsert_skill_proposal(
                proposal_id=pid,
                project_id=project_id,
                skill_name=str(cand.get("skill_name") or "unknown-skill"),
                role=str(cand.get("role") or "general"),
                source_repo=str(cand.get("source_repo") or ""),
                source_url=str(cand.get("source_url") or ""),
                trust_tier=str(cand.get("trust_tier") or "COMMUNITY_UNVERIFIED"),
                license_verdict=str(cand.get("license_verdict") or "UNKNOWN"),
                safety_passed=bool(cand.get("safety_passed", False)),
                recommended_action=action,
                status=st,
                rationale=str(cand.get("rationale") or ""),
                payload=cand,
            )
            stored.append(_serialize_row(row))
        return stored

    @application.post("/work-orders", dependencies=[Depends(auth_worker)])
    def create_work_order(req: WorkOrderCreateReq) -> dict[str, Any]:
        order_id = req.order_id or f"wo-{uuid.uuid4().hex[:10]}"
        run_id = req.run_id or f"run-{order_id}"
        target_branch = (req.target_branch or "").strip() or f"adlc/{order_id}"

        telemetry_map = _db.get_skill_telemetry_map() if hasattr(_db, "get_skill_telemetry_map") else {}
        strategy = select_optimal_execution_strategy(
            goal=req.goal,
            spec_markdown=req.spec_markdown,
            role=req.role,
            allowed_paths=req.allowed_paths,
            stack_tags=req.stack_tags,
            telemetry_by_skill=telemetry_map,
            max_skills=req.max_skills,
            max_tokens_budget=req.skill_tokens_budget,
        )
        effective_model_role = strategy["recommended_model_role"]

        try:
            model_sel = _maas.select_live_model(
                role=effective_model_role,
                requested_model=req.requested_model,
                strict_live=req.strict_live_models,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        stored_proposals: list[dict[str, Any]] = []
        if req.auto_hunt_skills and strategy.get("skill_gap_proposals"):
            stored_proposals = _persist_skill_proposals(req.project_id, strategy["skill_gap_proposals"])

        gotchas = _vector.query(
            req.goal,
            top_k=5,
            min_similarity=0.0,
            project_id=req.project_id,
            stack_tags=req.stack_tags,
        )
        active_rules = (
            _db.list_crystallized_rules(project_id=req.project_id, statuses=("ACTIVE", "SHADOW"))
            if hasattr(_db, "list_crystallized_rules")
            else []
        )
        strategy_summary = {
            "risk_tier": strategy["risk_tier"],
            "execution_mode": strategy["execution_mode"],
            "recommended_model_role": effective_model_role,
            "require_cross_family_review": strategy["require_cross_family_review"],
            "doer_tokens_budget_used": strategy["doer_tokens_budget_used"],
            "skill_gap_detected": strategy["skill_gap_detected"],
            "decision_rationale": strategy["decision_rationale"],
        }
        ctx_pack = build_work_order_context_pack(
            goal=req.goal,
            spec_markdown=req.spec_markdown,
            gotchas=gotchas,
            active_rules=active_rules,
            injected_skills=strategy["injected_skills"],
            verifier_skill_checklists=strategy["verifier_skill_checklists"],
            execution_strategy=strategy_summary,
        )
        created = _db.create_work_order(
            order_id=order_id,
            run_id=run_id,
            project_id=req.project_id,
            repo_url=req.repo_url,
            base_branch=req.base_branch,
            target_branch=target_branch,
            goal=req.goal,
            spec_markdown=req.spec_markdown,
            allowed_paths=req.allowed_paths,
            allow_privileged_paths=req.allow_privileged_paths,
            verify_commands=req.verify_commands,
            assigned_model=model_sel["selected_model"],
            assigned_family=model_sel["selected_family"],
            reviewer_model=model_sel["reviewer_model"],
            reviewer_family=model_sel["reviewer_family"],
            model_source=model_sel["source"],
            max_retries=max(1, int(req.max_retries)),
            context_pack=ctx_pack,
        )
        _bus.publish_event(
            run_id=run_id,
            actor="adlc_brain",
            event_type="work_order.created",
            payload={
                "order_id": order_id,
                "project_id": req.project_id,
                "assigned_model": model_sel["selected_model"],
                "reviewer_model": model_sel["reviewer_model"],
                "anti_bias_verified": model_sel["anti_bias_verified"],
                "model_source": model_sel["source"],
                "execution_mode": strategy["execution_mode"],
                "risk_tier": strategy["risk_tier"],
                "injected_skills": [s["skill_id"] for s in strategy["injected_skills"]],
                "skill_gap_detected": strategy["skill_gap_detected"],
            },
        )
        return {
            "work_order": _serialize_row(created),
            "model_selection": model_sel,
            "strategy": strategy,
            "stored_skill_proposals": stored_proposals,
        }

    @application.get("/work-orders", dependencies=[Depends(auth_any)])
    def list_work_orders(project_id: str | None = None, status: str | None = None, limit: int = 50) -> dict[str, Any]:
        rows = _db.list_work_orders(project_id=project_id, status=status, limit=limit)
        return {"work_orders": [_serialize_row(r) for r in rows]}

    @application.get("/work-orders/{order_id}", dependencies=[Depends(auth_any)])
    def get_work_order(order_id: str) -> dict[str, Any]:
        row = _db.get_work_order(order_id)
        if not row:
            raise HTTPException(status_code=404, detail=f"Work order {order_id} not found")
        return {"work_order": _serialize_row(row)}

    @application.post("/workers/lease", dependencies=[Depends(auth_worker)])
    def lease_work_order(req: RunnerLeaseReq) -> dict[str, Any]:
        leased = _db.lease_next_work_order(
            worker_id=req.worker_id,
            project_id=req.project_id,
            lease_ttl_sec=req.lease_ttl_sec,
        )
        if not leased:
            return {"leased": False, "work_order": None}
        _bus.publish_event(
            run_id=str(leased["run_id"]),
            actor=f"runner:{req.worker_id}",
            event_type="work_order.leased",
            payload={
                "order_id": leased["order_id"],
                "attempt": leased["attempt"],
                "assigned_model": leased["assigned_model"],
            },
        )
        return {"leased": True, "work_order": _serialize_row(leased)}

    @application.post("/workers/heartbeat", dependencies=[Depends(auth_worker)])
    def heartbeat_work_order(req: RunnerHeartbeatReq) -> dict[str, Any]:
        updated = _db.heartbeat_work_order(
            order_id=req.order_id,
            worker_id=req.worker_id,
            lease_ttl_sec=req.lease_ttl_sec,
        )
        if not updated:
            raise HTTPException(
                status_code=409,
                detail={"code": "LEASE_NOT_HELD", "order_id": req.order_id, "worker_id": req.worker_id},
            )
        return {"ok": True, "work_order": _serialize_row(updated), "progress_note": req.progress_note}

    @application.post("/workers/submit", dependencies=[Depends(auth_worker)])
    def submit_work_order(req: RunnerSubmitReq) -> dict[str, Any]:
        wo = _db.get_work_order(req.order_id)
        if not wo:
            raise HTTPException(status_code=404, detail=f"Work order {req.order_id} not found")
        if wo.get("status") != "LEASED" or wo.get("leased_by") != req.worker_id:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "WORK_ORDER_NOT_LEASED_BY_WORKER",
                    "order_id": req.order_id,
                    "status": wo.get("status"),
                    "leased_by": wo.get("leased_by"),
                },
            )

        submission_payload = req.model_dump()
        active_rules = (
            _db.list_crystallized_rules(project_id=str(wo.get("project_id") or "default"), statuses=("ACTIVE", "SHADOW"))
            if hasattr(_db, "list_crystallized_rules")
            else []
        )
        ver = run_independent_work_order_verification(
            work_order=wo,
            submission=submission_payload,
            active_rules=active_rules,
            maas_gateway=_maas,
            sandbox_runner=_sandbox if req.run_sandbox_verify else None,
            enable_cross_family_review=req.enable_cross_family_review,
            run_sandbox_verify=req.run_sandbox_verify,
        )

        computed_sha = ver["computed_diff_sha256"]
        cur_attempt = int(wo.get("attempt") or 1)
        max_retries = int(wo.get("max_retries") or 3)
        ctx_pack = dict(wo.get("context_pack") or {})
        hitl_approval: dict[str, Any] | None = None
        ceiling_id: int | None = None

        if ver["passed"]:
            new_status = "WAITING_HITL"
            new_attempt = cur_attempt
            approval_id = f"hitl-wo-{req.order_id[-8:]}-a{cur_attempt}-{uuid.uuid4().hex[:4]}"
            hitl_cfg = _policy.hitl_config
            hitl_approval = _db.create_human_approval(
                approval_id=approval_id,
                run_id=str(wo["run_id"]),
                approval_type="work_order_delivery",
                domain_key=str(wo.get("project_id") or "default"),
                diff_sha256=computed_sha,
                summary=(
                    f"Work Order {req.order_id} ({wo.get('target_branch')}) passed independent ADLC verification "
                    f"[runner={req.worker_id}, model={req.model_used}, reviewer={wo.get('reviewer_model')}]: "
                    f"{req.runner_summary or wo.get('goal', '')}"
                ),
                payload={
                    "order_id": req.order_id,
                    "project_id": wo.get("project_id"),
                    "repo_url": wo.get("repo_url"),
                    "target_branch": req.branch_name or wo.get("target_branch"),
                    "commit_sha": req.commit_sha,
                    "changed_files": req.changed_files,
                    "assigned_model": wo.get("assigned_model"),
                    "reviewer_model": wo.get("reviewer_model"),
                    "verification": ver,
                },
                ttl_hours=int(hitl_cfg.get("default_ttl_hours", 24)),
            )
            approval_id_out: str | None = approval_id
        elif cur_attempt < max_retries:
            new_status = "QUEUED"
            new_attempt = cur_attempt + 1
            ctx_pack["previous_failure_feedback"] = (
                f"Attempt {cur_attempt}/{max_retries} failed independent ADLC verification: "
                + "; ".join(ver["failure_reasons"])
            )
            approval_id_out = None
        else:
            new_status = "ESCALATED"
            new_attempt = cur_attempt
            ctx_pack["previous_failure_feedback"] = (
                f"Circuit Breaker ESCALATED after {cur_attempt}/{max_retries} attempts: "
                + "; ".join(ver["failure_reasons"])
            )
            if hasattr(_db, "record_ceiling"):
                ceiling_id = _db.record_ceiling(
                    run_id=str(wo["run_id"]),
                    domain_key=str(wo.get("project_id") or "default"),
                    title=f"WorkOrder {req.order_id} failed after {cur_attempt} attempts",
                    diagnosis="model-ceiling",
                    model_version=req.model_used or str(wo.get("assigned_model") or "unknown"),
                    failing_check="; ".join(ver["failure_reasons"])[:400],
                    observed_output=req.verify_output[:1000],
                    next_try_hint="Review failure reasons or switch runner model via live CLIProxy roster.",
                )
            approval_id = f"hitl-esc-{req.order_id[-8:]}-{uuid.uuid4().hex[:4]}"
            hitl_cfg = _policy.hitl_config
            hitl_approval = _db.create_human_approval(
                approval_id=approval_id,
                run_id=str(wo["run_id"]),
                approval_type="work_order_escalation",
                domain_key=str(wo.get("project_id") or "default"),
                diff_sha256=computed_sha,
                summary=f"ESCALATED Work Order {req.order_id}: {'; '.join(ver['failure_reasons'])[:260]}",
                payload={
                    "order_id": req.order_id,
                    "ceiling_id": ceiling_id,
                    "failure_reasons": ver["failure_reasons"],
                    "verification": ver,
                },
                ttl_hours=int(hitl_cfg.get("default_ttl_hours", 24)),
            )
            approval_id_out = approval_id

        updated = _db.update_work_order_after_verification(
            order_id=req.order_id,
            new_status=new_status,
            submission=submission_payload,
            verification=ver,
            diff_sha256=computed_sha,
            attempt=new_attempt,
            context_pack=ctx_pack,
            hitl_approval_id=approval_id_out,
        )
        skill_telemetry_updates: list[dict[str, Any]] = []
        if hasattr(_db, "record_skill_outcome"):
            for sk in list(ctx_pack.get("injected_skills") or []):
                sid = str(sk.get("skill_id") or "").strip()
                if not sid:
                    continue
                rec = _db.record_skill_outcome(
                    skill_id=sid,
                    passed=bool(ver["passed"]),
                    is_first_pass=(cur_attempt == 1),
                    tokens_overhead=int(sk.get("doer_tokens_est") or 0),
                )
                skill_telemetry_updates.append(_serialize_row(rec))

        _bus.publish_event(
            run_id=str(wo["run_id"]),
            actor="adlc_independent_verifier",
            event_type=f"work_order.{new_status.lower()}",
            payload={
                "order_id": req.order_id,
                "worker_id": req.worker_id,
                "verdict": ver["verdict"],
                "new_status": new_status,
                "attempt": new_attempt,
                "diff_sha256": computed_sha,
                "hitl_approval_id": approval_id_out,
                "ceiling_id": ceiling_id,
                "skill_telemetry_count": len(skill_telemetry_updates),
            },
        )
        return {
            "work_order": _serialize_row(updated) if updated else None,
            "verification": ver,
            "hitl_approval": _serialize_row(hitl_approval) if hitl_approval else None,
            "ceiling_id": ceiling_id,
            "skill_telemetry_updates": skill_telemetry_updates,
        }

    # --- ADLC 3.3: Autonomous Role Skill Registry, Zero-Trust Skill Hunter & Early Strategy Optimizer ---
    @application.get("/skills", dependencies=[Depends(auth_any)])
    def list_skills_registry() -> dict[str, Any]:
        skills = load_local_skills()
        telemetry_map = _db.get_skill_telemetry_map() if hasattr(_db, "get_skill_telemetry_map") else {}
        enriched: list[dict[str, Any]] = []
        for sk in skills:
            tel = telemetry_map.get(sk["skill_id"]) or {}
            applied = int(tel.get("applied_count") or 0)
            first_pass = int(tel.get("first_pass_count") or 0)
            enriched.append(
                {
                    "skill_id": sk["skill_id"],
                    "role": sk["role"],
                    "version": sk["version"],
                    "license": sk["license"],
                    "risk_tier": sk["risk_tier"],
                    "source_ref": sk["source_ref"],
                    "description": sk["description"],
                    "spec_valid": sk["spec_valid"],
                    "triggers": sk["triggers"],
                    "doer_tokens_est": sk["doer_tokens_est"],
                    "verifier_tokens_est": sk["verifier_tokens_est"],
                    "telemetry": {
                        "status": tel.get("status", "ACTIVE"),
                        "applied_count": applied,
                        "first_pass_count": first_pass,
                        "first_pass_rate": round(first_pass / applied, 3) if applied > 0 else None,
                        "failure_count": int(tel.get("failure_count") or 0),
                    },
                }
            )
        return {"count": len(enriched), "skills": enriched}

    @application.post("/skills/recommend", dependencies=[Depends(auth_any)])
    def recommend_skills_and_strategy(req: SkillRecommendReq) -> dict[str, Any]:
        telemetry_map = _db.get_skill_telemetry_map() if hasattr(_db, "get_skill_telemetry_map") else {}
        strategy = select_optimal_execution_strategy(
            goal=req.goal,
            spec_markdown=req.spec_markdown,
            role=req.role,
            allowed_paths=req.allowed_paths,
            stack_tags=req.stack_tags,
            telemetry_by_skill=telemetry_map,
            max_skills=req.max_skills,
            max_tokens_budget=req.skill_tokens_budget,
        )
        stored = (
            _persist_skill_proposals(req.project_id, strategy["skill_gap_proposals"])
            if req.persist_proposals and strategy.get("skill_gap_proposals")
            else []
        )
        return {"strategy": strategy, "stored_skill_proposals": stored}

    @application.post("/skills/hunt", dependencies=[Depends(auth_worker)])
    def hunt_external_skills(req: SkillHuntReq) -> dict[str, Any]:
        local_ids = {s["skill_id"] for s in load_local_skills()}
        candidates = discover_external_skill_candidates(
            goal=req.goal,
            stack_tags=req.stack_tags,
            allowed_paths=req.allowed_paths,
            existing_skill_ids=local_ids,
            live_probe_url=req.live_probe_url,
        )
        stored = _persist_skill_proposals(req.project_id, candidates) if req.persist_proposals else []
        return {"candidates_found": len(candidates), "candidates": candidates, "stored_proposals": stored}

    @application.get("/skills/proposals", dependencies=[Depends(auth_any)])
    def list_skill_proposals(project_id: str | None = None, status: str | None = None, limit: int = 50) -> dict[str, Any]:
        rows = _db.list_skill_proposals(project_id=project_id, status=status, limit=limit) if hasattr(_db, "list_skill_proposals") else []
        return {"proposals": [_serialize_row(r) for r in rows]}

    @application.post("/skills/proposals/{proposal_id}/decide", dependencies=[Depends(auth_admin)])
    def decide_skill_proposal(proposal_id: str, req: SkillProposalDecisionReq) -> dict[str, Any]:
        decision_norm = req.decision.strip().upper()
        if decision_norm not in ("ADOPTED", "SHADOW", "REJECTED"):
            raise HTTPException(status_code=400, detail="decision must be 'ADOPTED', 'SHADOW', or 'REJECTED'")
        if not hasattr(_db, "decide_skill_proposal"):
            raise HTTPException(status_code=501, detail="Skill proposal store not available")
        updated = _db.decide_skill_proposal(
            proposal_id=proposal_id,
            target_status=decision_norm,
            approved_by=req.approver_id,
            rationale=req.rationale,
        )
        if not updated:
            raise HTTPException(status_code=404, detail=f"Skill proposal {proposal_id} not found")
        return {"proposal": _serialize_row(updated)}

    @application.post("/skills/audit-content", dependencies=[Depends(auth_any)])
    def audit_skill_content(req: SkillAuditContentReq) -> dict[str, Any]:
        return audit_external_skill_safety(
            raw_markdown=req.raw_markdown,
            license_name=req.license_name,
            source_repo=req.source_repo,
            source_url=req.source_url,
        )

    return application


if os.getenv("ADLC_LAZY_INIT") != "1":
    app = create_app()
else:
    app = None  # type: ignore[assignment]
