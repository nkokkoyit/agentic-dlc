from pathlib import PurePosixPath
from typing import ClassVar

import networkx as nx
from pydantic import BaseModel, Field


class DAGNode(BaseModel):
    task_id: str
    title: str
    assigned_role: str
    model_tier: str  # planner | secops | arbitrator | code_small
    owned_paths: list[str] = Field(default_factory=list)
    excluded_paths: list[str] = Field(default_factory=list)
    depends_on: list[str] = Field(default_factory=list)


class ConstraintTriage(BaseModel):
    """ADLC 2.1 — ÷30 Constraint Triage (adapted from be-superintelligent)."""

    real_constraints: list[str] = Field(default_factory=list)
    inherited_bypassed: list[str] = Field(default_factory=list)
    verification_constraints: list[str] = Field(default_factory=list)


class DAGPlan(BaseModel):
    goal: str
    route_mode: str  # hotfix_shortcut | full_dag | custom_dag
    skipped_stages: list[str] = Field(default_factory=list)
    parallel_groups: list[list[str]] = Field(default_factory=list)
    use_swarm: bool
    nodes: list[DAGNode]
    injected_gotchas: list[str] = Field(default_factory=list)
    constraint_triage: ConstraintTriage = Field(default_factory=ConstraintTriage)
    verification_harness_step0: list[str] = Field(default_factory=list)


def _normalize_posix(path: str) -> tuple[PurePosixPath, bool]:
    cleaned = path.strip()
    is_dir = cleaned.endswith("/")
    norm = PurePosixPath(cleaned.rstrip("/") or ".")
    return norm, is_dir


def _paths_overlap(
    path_a: str,
    excl_a: list[str],
    path_b: str,
    excl_b: list[str],
) -> bool:
    """Return True if path_a and path_b overlap (exact match or nested parent/child) unless excluded."""
    pa, _ = _normalize_posix(path_a)
    pb, _ = _normalize_posix(path_b)
    if pa == pb:
        return True

    # If pb is inside pa (pa is parent dir of pb), check if pb is explicitly excluded by A
    if pb.is_relative_to(pa):
        for ex in excl_a:
            pe, _ = _normalize_posix(ex)
            if pb == pe or pb.is_relative_to(pe):
                return False
        return True

    # If pa is inside pb (pb is parent dir of pa), check if pa is explicitly excluded by B
    if pa.is_relative_to(pb):
        for ex in excl_b:
            pe, _ = _normalize_posix(ex)
            if pa == pe or pa.is_relative_to(pe):
                return False
        return True

    return False


class DynamicDAGPlanner:
    """Goal-oriented Dynamic DAG Planner with nested ownership validation & ÷30 Constraint Triage."""

    HOTFIX_KEYWORDS: ClassVar[tuple[str, ...]] = (
        "hotfix",
        "fix bug",
        "sửa lỗi",
        "chia cho 0",
        "typo",
        "crash",
        "patch",
        "parse_phone",
    )

    def _detect_domain(self, goal: str, explicit_domain: str | None) -> str:
        if explicit_domain:
            return explicit_domain.strip().lower()
        low = goal.lower()
        if any(k in low for k in ("hsk", "pinyin", "tiếng trung", "tieng trung", "flashcard", "mock exam")):
            return "hsk"
        if any(k in low for k in ("ats", "topcv", "tuyển dụng", "tuyen dung", "cv pdf", "resume")):
            return "ats"
        return "generic_webapp"

    def synthesize(
        self,
        goal: str,
        gotcha_ids: list[str] | None = None,
        custom_nodes: list[DAGNode] | None = None,
        domain: str | None = None,
        repo_structure: list[str] | None = None,
    ) -> DAGPlan:
        gotchas = gotcha_ids or []
        lower = goal.lower()
        resolved_domain = self._detect_domain(goal, domain)
        is_hotfix = (
            custom_nodes is None
            and any(k in lower for k in self.HOTFIX_KEYWORDS)
            and "hệ thống" not in lower
            and "ats" not in lower
        )

        if custom_nodes is not None:
            nodes = custom_nodes
            skipped = []
            route_mode = "custom_dag"
            triage = ConstraintTriage(
                real_constraints=[
                    "PII & Nghị định 13/2023/NĐ-CP compliance",
                    "Zero-egress sandbox isolation for test execution",
                ],
                inherited_bypassed=[
                    "Sequential handoff wait between independent backend/frontend tracks",
                    "Multi-round manual spec meetings before executable contract",
                ],
                verification_constraints=[
                    "Disjoint file ownership verified before Wave 2",
                    "0-token Contract-to-UI Parity + automated acceptance + Red-Team :ro suite green before delivery",
                ],
            )
            step0_checks = [
                "Confirm OpenAPI/interface contract + fixtures before Wave 2 parallel execution",
                "Enforce 0-token Contract-to-UI Parity Check (Backend routes <-> OpenAPI <-> Frontend JS)",
                "Run pytest acceptance + ruff lint + bandit SAST + Red-Team :ro checks as automated rejection gate",
                f"Inject domain-scoped Gotchas ({resolved_domain}): {gotchas}",
            ]
        elif is_hotfix:
            nodes = [
                DAGNode(
                    task_id="T1_REPRO_TEST",
                    title="Write minimal failing regression test in isolated sandbox",
                    assigned_role="devpod_backend",
                    model_tier="code_small",
                    owned_paths=["tests/"],
                    depends_on=[],
                ),
                DAGNode(
                    task_id="T2_PATCH",
                    title="Apply targeted fix and verify pytest + ruff pass",
                    assigned_role="devpod_backend",
                    model_tier="code_small",
                    owned_paths=["src/"],
                    depends_on=["T1_REPRO_TEST"],
                ),
                DAGNode(
                    task_id="T3_VERIFY_RO",
                    title="Independent read-only verifier diff, SAST & blast-radius audit",
                    assigned_role="secops_verifier",
                    model_tier="secops",
                    owned_paths=[],
                    depends_on=["T2_PATCH"],
                ),
            ]
            skipped = ["market_research", "arch_council_debate"]
            route_mode = "hotfix_shortcut"
            triage = ConstraintTriage(
                real_constraints=["Preserve caller contracts and zero regressions"],
                inherited_bypassed=["Market research", "Architecture council debate"],
                verification_constraints=["Minimal reproduction test fails before patch and passes after"],
            )
            step0_checks = [
                "Reproduce failing case in hardened sandbox before touching src/",
                "Verify AST blast radius stays within Tier 1 limit (<=3 nodes)",
                "Run pytest + ruff check + bandit SAST in read-only verifier",
            ]
        elif resolved_domain == "ats":
            nodes = [
                DAGNode(
                    task_id="T0_MARKET",
                    title="Competitor benchmark & MVP scope (.adlc/00_COMPETITOR_BENCHMARK.md)",
                    assigned_role="market_research",
                    model_tier="planner",
                    owned_paths=[".adlc/00_COMPETITOR_BENCHMARK.md"],
                    depends_on=[],
                ),
                DAGNode(
                    task_id="T1_SCHEMA",
                    title="PostgreSQL Schema (Jobs, Candidates, Applications) + Kanban index",
                    assigned_role="devpod_data",
                    model_tier="code_small",
                    owned_paths=["backend/db/"],
                    depends_on=["T0_MARKET"],
                ),
                DAGNode(
                    task_id="T2_STORAGE",
                    title="Isolated CV Storage (S3/MinIO interface) + 15MB upload guard",
                    assigned_role="devpod_storage",
                    model_tier="code_small",
                    owned_paths=["backend/storage/"],
                    depends_on=["T0_MARKET"],
                ),
                DAGNode(
                    task_id="T3_AI_PARSER",
                    title="Async Redis Worker + LLM Resume Parser + E.164 phone + OCR fallback",
                    assigned_role="devpod_ai",
                    model_tier="planner",
                    owned_paths=["backend/parser/"],
                    depends_on=["T1_SCHEMA", "T2_STORAGE"],
                ),
                DAGNode(
                    task_id="T4_KANBAN_API",
                    title="FastAPI 5-state Kanban REST + WebSocket status updates",
                    assigned_role="devpod_backend",
                    model_tier="code_small",
                    owned_paths=["backend/api/"],
                    depends_on=["T1_SCHEMA"],
                ),
                DAGNode(
                    task_id="T5_PII_GUARD",
                    title="PII masking (0912***678), encryption & audit log (NĐ 13/2023)",
                    assigned_role="devpod_security",
                    model_tier="secops",
                    owned_paths=["backend/security/"],
                    depends_on=["T1_SCHEMA"],
                ),
                DAGNode(
                    task_id="T6_REDTEAM_QA",
                    title="Read-only Adversarial QA (PDF XSS fuzzing + 100-CV load test)",
                    assigned_role="secops_redteam",
                    model_tier="secops",
                    owned_paths=[],
                    depends_on=["T3_AI_PARSER", "T4_KANBAN_API", "T5_PII_GUARD"],
                ),
            ]
            skipped = []
            route_mode = "full_dag"
            triage = ConstraintTriage(
                real_constraints=[
                    "Nghị định 13/2023/NĐ-CP PII masking & audit logging",
                    "15MB PDF upload cap & isolated parser sandbox",
                ],
                inherited_bypassed=[
                    "Multi-week sequential waterfall between schema, storage, API, and security tracks",
                    "Manual line-by-line review before automated 4-Pass Elegance & Red-Team checks",
                ],
                verification_constraints=[
                    "Kanban query benchmark < 50ms",
                    "Automated XSS fuzzing & 100-CV burst test in :ro sandbox",
                ],
            )
            step0_checks = [
                "Define written 'good' spec + 4-Pass Elegance thresholds (<50ms, 15MB 413, PII mask, ruff 0)",
                "Seed domain-scoped Gotchas into DAG context before Wave 1",
                "Gate release behind :ro Red-Team XSS + burst load test",
            ]
        else:
            # Domain-agnostic full-stack DAG (adapts to HSK or any repository layout cleanly)
            roots = {p.strip().rstrip("/") for p in (repo_structure or []) if p.strip()}
            backend_dir = "src/server/" if ("src/server" in roots or not roots or resolved_domain == "hsk") else f"{min(roots)}/"
            web_dir = "src/web/" if ("src/web" in roots or not roots or resolved_domain == "hsk") else "frontend/"
            docs_dir = "docs/" if ("docs" in roots or not roots or resolved_domain == "hsk") else "specs/"

            nodes = [
                DAGNode(
                    task_id="T0_CONTRACT_SPEC",
                    title=f"[{resolved_domain.upper()}] Freeze OpenAPI contract & security acceptance harness",
                    assigned_role="arch_planner",
                    model_tier="planner",
                    owned_paths=[docs_dir],
                    depends_on=[],
                ),
                DAGNode(
                    task_id="T1_BACKEND_CORE",
                    title=f"[{resolved_domain.upper()}] Implement backend APIs, rate limits, auth TTL & domain validators",
                    assigned_role="devpod_backend",
                    model_tier="code_small",
                    owned_paths=[backend_dir],
                    depends_on=["T0_CONTRACT_SPEC"],
                ),
                DAGNode(
                    task_id="T2_FRONTEND_SYNC",
                    title=f"[{resolved_domain.upper()}] Sync UI screens & zero-innerHTML client callers to OpenAPI contract",
                    assigned_role="devpod_frontend",
                    model_tier="code_small",
                    owned_paths=[web_dir],
                    depends_on=["T0_CONTRACT_SPEC"],
                ),
                DAGNode(
                    task_id="T3_ACCEPTANCE_TESTS",
                    title=f"[{resolved_domain.upper()}] Automated pytest regression, rate-limit, TTL & XSS test suite",
                    assigned_role="devpod_qa",
                    model_tier="code_small",
                    owned_paths=["tests/"],
                    depends_on=["T1_BACKEND_CORE", "T2_FRONTEND_SYNC"],
                ),
                DAGNode(
                    task_id="T4_CONTRACT_PARITY_RO",
                    title=f"[{resolved_domain.upper()}] Read-only Verifier: 0-token Contract-to-UI Parity + Bandit SAST + Ruff",
                    assigned_role="secops_verifier",
                    model_tier="secops",
                    owned_paths=[],
                    depends_on=["T3_ACCEPTANCE_TESTS"],
                ),
            ]
            skipped = []
            route_mode = "full_dag"
            triage = ConstraintTriage(
                real_constraints=[
                    "Nghị định 13/2023/NĐ-CP PII masking & audited reveal",
                    "Zero-XSS DOM rendering (0 innerHTML) + Backend/OpenAPI/UI parity",
                    "Zero Medium/High SAST findings (Bandit) + Rate-limiting & Session TTL",
                ],
                inherited_bypassed=[
                    "Sequential wait between backend and frontend once OpenAPI contract is frozen",
                    "Manual route-by-route drift inspection (replaced by 0-token Contract Parity Gate)",
                ],
                verification_constraints=[
                    "100% backend /api/* routes documented in docs/openapi_contract.md and wired in frontend",
                    "ruff 0 errors + bandit -ll 0 findings + 100% pytest PASS in :ro verifier",
                ],
            )
            step0_checks = [
                f"Freeze {docs_dir}openapi_contract.md before Wave 1 parallel backend/frontend execution",
                "Run 0-token Contract-to-UI Parity Check (Backend <-> OpenAPI <-> Frontend JS)",
                "Gate PR merge behind ruff + bandit -ll + pytest + domain 0-token validator",
                f"Inject domain-scoped Gotchas ({resolved_domain}): {gotchas}",
            ]

        graph = nx.DiGraph()
        for n in nodes:
            graph.add_node(n.task_id)
            for dep in n.depends_on:
                graph.add_edge(dep, n.task_id)

        if not nx.is_directed_acyclic_graph(graph):
            raise ValueError("Synthesized task graph contains a cycle")

        parallel_groups = [sorted(gen) for gen in nx.topological_generations(graph)]
        max_parallel = max((len(g) for g in parallel_groups), default=1)
        # Cost discipline rule: only spawn parallel Swarm when >= 2 independent branches exist
        use_swarm = max_parallel >= 2 and route_mode in ("full_dag", "custom_dag")

        self._validate_file_ownership(nodes, parallel_groups)

        return DAGPlan(
            goal=goal,
            route_mode=route_mode,
            skipped_stages=skipped,
            parallel_groups=parallel_groups,
            use_swarm=use_swarm,
            nodes=nodes,
            injected_gotchas=gotchas,
            constraint_triage=triage,
            verification_harness_step0=step0_checks,
        )

    @staticmethod
    def _validate_file_ownership(nodes: list[DAGNode], parallel_groups: list[list[str]]) -> None:
        node_map = {n.task_id: n for n in nodes}
        for group in parallel_groups:
            claimed: list[tuple[str, str, list[str]]] = []
            for tid in group:
                node = node_map[tid]
                for path in node.owned_paths:
                    for prev_tid, prev_path, prev_excl in claimed:
                        if prev_tid != tid and _paths_overlap(prev_path, prev_excl, path, node.excluded_paths):
                            raise ValueError(
                                f"File ownership collision in parallel group: '{path}' ({tid}) overlaps '{prev_path}' ({prev_tid})"
                            )
                    claimed.append((tid, path, node.excluded_paths))
