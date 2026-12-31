-- ============================================================================
-- ADLC 2.2 Governance, Immutable XAI Audit, HITL Approvals, AST Graph & OTel Schema
-- ============================================================================

-- 1. Core Run Audit (compatible with original init-db.sql + extended metadata)
CREATE TABLE IF NOT EXISTS audit_runs (
    run_id VARCHAR(64) PRIMARY KEY,
    goal_description TEXT NOT NULL,
    status VARCHAR(32) NOT NULL,
    route_mode VARCHAR(32) DEFAULT 'full_dag',
    total_tokens INT DEFAULT 0,
    estimated_cost_usd NUMERIC(10,6) DEFAULT 0,
    cycle_time_sec NUMERIC(10,2) DEFAULT 0,
    policy_version VARCHAR(32) DEFAULT '2.2.0',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 2. Multi-Agent Debate & XAI 3-Part Decision Records (Immutable Append-Only: ON DELETE RESTRICT)
CREATE TABLE IF NOT EXISTS debate_records (
    debate_id SERIAL PRIMARY KEY,
    run_id VARCHAR(64) REFERENCES audit_runs(run_id) ON DELETE RESTRICT,
    topic VARCHAR(255) NOT NULL,
    autonomy_tier VARCHAR(16) NOT NULL DEFAULT 'tier_2',
    resolution_protocol VARCHAR(32) NOT NULL DEFAULT 'mcda_arbitrator',
    proposal_secops TEXT NOT NULL,
    proposal_techlead TEXT NOT NULL,
    selected_option VARCHAR(64) NOT NULL,
    rationale TEXT NOT NULL,
    alternatives_rejected JSONB DEFAULT '[]'::jsonb,
    assumptions_ledger JSONB DEFAULT '{}'::jsonb,
    proposals_snapshot JSONB DEFAULT '[]'::jsonb,
    blast_radius JSONB DEFAULT '{}'::jsonb,
    model_lineage JSONB DEFAULT '{}'::jsonb,
    gotcha_refs JSONB DEFAULT '[]'::jsonb,
    policy_version VARCHAR(32) DEFAULT '2.2.0',
    rollback_handle VARCHAR(128),
    arbitrator_score NUMERIC(5,2),
    confidence_margin NUMERIC(5,2),
    rounds_used INT DEFAULT 1,
    needs_followup_round BOOLEAN DEFAULT FALSE,
    move37_applicable BOOLEAN DEFAULT FALSE,
    move37_present BOOLEAN DEFAULT FALSE,
    escalated_to_human BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 3. PDCA Continuous Improvement Metrics (Immutable Append-Only: ON DELETE RESTRICT)
CREATE TABLE IF NOT EXISTS pdca_metrics (
    metric_id SERIAL PRIMARY KEY,
    run_id VARCHAR(64) REFERENCES audit_runs(run_id) ON DELETE RESTRICT,
    sprint_name VARCHAR(64) NOT NULL,
    error_rate NUMERIC(5,2),
    reduction_pct NUMERIC(5,2),
    automation_rate NUMERIC(5,2),
    decision_accuracy_pct NUMERIC(5,2),
    adaptation_time_sec NUMERIC(10,2),
    cost_per_accepted_change_usd NUMERIC(10,6),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 4. Relational Code Knowledge Graph (AST Nodes & Edges for Blast Radius)
CREATE TABLE IF NOT EXISTS code_nodes (
    node_id VARCHAR(255) PRIMARY KEY,
    repo_name VARCHAR(128) NOT NULL,
    file_path VARCHAR(512) NOT NULL,
    symbol_name VARCHAR(255) NOT NULL,
    node_type VARCHAR(32) NOT NULL, -- module, class, function, api_endpoint, table
    metadata JSONB DEFAULT '{}'::jsonb,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS code_edges (
    edge_id SERIAL PRIMARY KEY,
    source_node_id VARCHAR(255) REFERENCES code_nodes(node_id) ON DELETE CASCADE,
    target_node_id VARCHAR(255) REFERENCES code_nodes(node_id) ON DELETE CASCADE,
    edge_type VARCHAR(32) NOT NULL, -- imports, calls, inherits, reads_table, exposes_api
    UNIQUE (source_node_id, target_node_id, edge_type)
);

CREATE INDEX IF NOT EXISTS idx_code_edges_target ON code_edges(target_node_id);
CREATE INDEX IF NOT EXISTS idx_code_edges_source ON code_edges(source_node_id);
CREATE INDEX IF NOT EXISTS idx_code_nodes_repo_file ON code_nodes(repo_name, file_path);

-- 5. API Contracts Registry
CREATE TABLE IF NOT EXISTS api_contracts (
    contract_id SERIAL PRIMARY KEY,
    repo_name VARCHAR(128) NOT NULL,
    method VARCHAR(16) NOT NULL,
    path VARCHAR(255) NOT NULL,
    request_schema JSONB DEFAULT '{}'::jsonb,
    response_schema JSONB DEFAULT '{}'::jsonb,
    pii_fields JSONB DEFAULT '[]'::jsonb,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (repo_name, method, path)
);

-- 6. OpenTelemetry-Compatible Agent Execution Traces (Immutable Append-Only: ON DELETE RESTRICT)
CREATE TABLE IF NOT EXISTS agent_traces (
    trace_id VARCHAR(64) NOT NULL,
    span_id VARCHAR(64) PRIMARY KEY,
    parent_span_id VARCHAR(64),
    run_id VARCHAR(64) REFERENCES audit_runs(run_id) ON DELETE RESTRICT,
    agent_role VARCHAR(64) NOT NULL,
    model_id VARCHAR(128),
    action_name VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL,
    tokens_in INT DEFAULT 0,
    tokens_out INT DEFAULT 0,
    cost_usd NUMERIC(10,6) DEFAULT 0,
    latency_ms NUMERIC(10,2) DEFAULT 0,
    attributes JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_agent_traces_run ON agent_traces(run_id);

-- 7. PII Access & Redaction Audit Log (Nghị định 13/2023/NĐ-CP)
CREATE TABLE IF NOT EXISTS pii_access_audit (
    audit_id SERIAL PRIMARY KEY,
    run_id VARCHAR(64),
    actor VARCHAR(128) NOT NULL,
    action VARCHAR(64) NOT NULL,
    pii_types_detected JSONB DEFAULT '[]'::jsonb,
    redacted BOOLEAN DEFAULT TRUE,
    reason TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 8. Earned & Expiring Autonomy Grants (SANS Autonomy Matrix)
CREATE TABLE IF NOT EXISTS autonomy_grants (
    domain_key VARCHAR(128) PRIMARY KEY,
    current_tier VARCHAR(16) NOT NULL, -- tier_1, tier_2, tier_3
    model_version VARCHAR(128) NOT NULL,
    recent_decisions INT DEFAULT 0,
    recent_overrides INT DEFAULT 0,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    demoted_reason TEXT,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 9. ADLC 2.1 Empirical Ceiling Registry (IMPOSSIBLE.md DB-backed log for rerun & autonomy recovery)
CREATE TABLE IF NOT EXISTS ceiling_registry (
    ceiling_id SERIAL PRIMARY KEY,
    run_id VARCHAR(64),
    domain_key VARCHAR(128) NOT NULL DEFAULT 'general',
    title VARCHAR(255) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'OPEN', -- OPEN | SOLVED
    diagnosis VARCHAR(32) NOT NULL DEFAULT 'model-ceiling', -- underspecified | missing-check | model-ceiling
    model_version VARCHAR(128) DEFAULT 'unknown',
    failing_check TEXT NOT NULL,
    observed_output TEXT DEFAULT '',
    next_try_hint TEXT DEFAULT '',
    solved_by_model VARCHAR(128),
    resolution_note TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    solved_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_ceiling_registry_status ON ceiling_registry(status, domain_key);
CREATE INDEX IF NOT EXISTS idx_ceiling_registry_run ON ceiling_registry(run_id);

-- 10. ADLC 2.2 Closed-Loop Human Approvals Queue (Anti-TOCTOU diff_sha256 + 24h TTL Fail-Closed)
CREATE TABLE IF NOT EXISTS human_approvals (
    approval_id VARCHAR(64) PRIMARY KEY,
    run_id VARCHAR(64) REFERENCES audit_runs(run_id) ON DELETE RESTRICT,
    debate_id INT REFERENCES debate_records(debate_id) ON DELETE RESTRICT,
    approval_type VARCHAR(32) NOT NULL DEFAULT 'tier3_decision', -- tier3_decision | budget_topup
    domain_key VARCHAR(128) NOT NULL DEFAULT 'general',
    status VARCHAR(16) NOT NULL DEFAULT 'PENDING', -- PENDING | APPROVED | REJECTED | EXPIRED
    diff_sha256 VARCHAR(128) NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    payload_json JSONB DEFAULT '{}'::jsonb,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    approver_id VARCHAR(128),
    decision_rationale TEXT,
    auto_gotcha_id VARCHAR(64),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_human_approvals_status ON human_approvals(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_human_approvals_run ON human_approvals(run_id);

-- 11. ADLC 2.4 Gotcha Effectiveness Telemetry (Repeat Defect Rate & Promotion/Decay evidence)
CREATE TABLE IF NOT EXISTS gotcha_effectiveness (
    event_id SERIAL PRIMARY KEY,
    gotcha_id VARCHAR(64) NOT NULL,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    run_id VARCHAR(64),
    outcome VARCHAR(32) NOT NULL, -- PREVENTED | REPEATED | FALSE_POSITIVE
    notes TEXT DEFAULT '',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_gotcha_eff_gid ON gotcha_effectiveness(gotcha_id, outcome);
CREATE INDEX IF NOT EXISTS idx_gotcha_eff_project ON gotcha_effectiveness(project_id, created_at);

-- 12. ADLC 2.4 Sprint Learning Snapshots & Shadow A/B Causal Audit
CREATE TABLE IF NOT EXISTS learning_snapshots (
    snapshot_id SERIAL PRIMARY KEY,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    sprint_name VARCHAR(64) NOT NULL,
    first_pass_gate_rate NUMERIC(5,2) NOT NULL,
    repeat_defect_rate NUMERIC(5,2) NOT NULL,
    mean_sandbox_retries NUMERIC(5,2) NOT NULL,
    goldfish_early_catch_rate NUMERIC(5,2) NOT NULL DEFAULT 0,
    cpac_usd NUMERIC(10,6) NOT NULL DEFAULT 0,
    hitl_reject_rate NUMERIC(5,2) NOT NULL DEFAULT 0,
    is_shadow_baseline BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_learning_snapshots_project ON learning_snapshots(project_id, created_at);

-- ============================================================================
-- ADLC 2.5 - 3.0: Single-Engine Postgres Hybrid Memory, RLS, Harness State,
-- Reverse-Spec Archaeology, Mutation Gate, Evidence Court & Rule Crystallizer
-- ============================================================================

-- Externalized Harness State columns on audit_runs (eliminates Context Rot)
ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS project_id VARCHAR(128) DEFAULT 'default';
ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS invariants_json JSONB DEFAULT '[]'::jsonb;
ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS allowed_paths_json JSONB DEFAULT '[]'::jsonb;

-- 13. Single-Engine Hybrid Vector + Full-Text Knowledge Store (Replaces ChromaDB)
CREATE TABLE IF NOT EXISTS gotcha_knowledge (
    gotcha_id VARCHAR(64) PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    content TEXT NOT NULL,
    category VARCHAR(64) NOT NULL DEFAULT 'general',
    severity VARCHAR(32) NOT NULL DEFAULT 'high',
    source_run VARCHAR(64) NOT NULL DEFAULT 'seed',
    scope_domains VARCHAR(255) NOT NULL DEFAULT 'global',
    reason TEXT NOT NULL DEFAULT '',
    exception TEXT NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    archived_reason TEXT DEFAULT '',
    tier VARCHAR(32) NOT NULL DEFAULT 'global_dna'
        CHECK (tier IN ('global_dna', 'stack_domain', 'project_local')),
    project_id VARCHAR(128) NOT NULL DEFAULT 'global',
    stack_tags VARCHAR(255) NOT NULL DEFAULT '',
    embedding DOUBLE PRECISION[] NOT NULL,
    search_tsv TSVECTOR GENERATED ALWAYS AS (
        to_tsvector('simple', coalesce(gotcha_id, '') || ' ' || coalesce(title, '') || ' ' || coalesce(content, '') || ' ' || coalesce(reason, ''))
    ) STORED,
    last_hit_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    false_positive_count INT NOT NULL DEFAULT 0,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_gotcha_knowledge_tsv ON gotcha_knowledge USING GIN (search_tsv);
CREATE INDEX IF NOT EXISTS idx_gotcha_knowledge_tier_proj ON gotcha_knowledge (tier, project_id, active);

-- Non-owner application role (NOBYPASSRLS) so PostgreSQL RLS is genuinely enforced
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'adlc_app') THEN
        CREATE ROLE adlc_app NOLOGIN NOBYPASSRLS;
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO adlc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE gotcha_knowledge TO adlc_app;

ALTER TABLE gotcha_knowledge ENABLE ROW LEVEL SECURITY;
ALTER TABLE gotcha_knowledge FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS gotcha_knowledge_tenant_isolation ON gotcha_knowledge;
CREATE POLICY gotcha_knowledge_tenant_isolation ON gotcha_knowledge
    USING (
        tier IN ('global_dna', 'stack_domain')
        OR current_setting('app.project_id', true) IS NULL
        OR current_setting('app.project_id', true) = ''
        OR current_setting('app.project_id', true) = '__admin__'
        OR lower(project_id) = lower(current_setting('app.project_id', true))
    )
    WITH CHECK (TRUE);

-- 14. ADLC 2.6 Reverse-Spec Archaeology (Git Forensics, Implicit Coupling & Prod Error Bindings)
CREATE TABLE IF NOT EXISTS code_archaeology_signals (
    signal_id SERIAL PRIMARY KEY,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    file_path VARCHAR(512) NOT NULL,
    churn_count INT NOT NULL DEFAULT 0,
    revert_count INT NOT NULL DEFAULT 0,
    fix_count INT NOT NULL DEFAULT 0,
    fragility_level VARCHAR(32) NOT NULL DEFAULT 'STABLE',
    historical_notes JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project_id, file_path)
);

CREATE TABLE IF NOT EXISTS implicit_coupling_edges (
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    source_file VARCHAR(512) NOT NULL,
    target_file VARCHAR(512) NOT NULL,
    shared_fix_count INT NOT NULL,
    co_change_ratio NUMERIC(4,3) NOT NULL,
    last_co_changed VARCHAR(64) DEFAULT '',
    PRIMARY KEY (project_id, source_file, target_file)
);

CREATE TABLE IF NOT EXISTS prod_error_bindings (
    binding_id SERIAL PRIMARY KEY,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    file_path VARCHAR(512) NOT NULL,
    error_signature VARCHAR(255) NOT NULL,
    occurrences_90d INT NOT NULL DEFAULT 1,
    last_seen_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project_id, file_path, error_signature)
);

-- 15. ADLC 2.6 Lightweight Mutation Testing Gate
CREATE TABLE IF NOT EXISTS mutation_gate_runs (
    mutation_run_id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    run_id VARCHAR(64),
    diff_sha256 VARCHAR(128) NOT NULL,
    total_mutants INT NOT NULL,
    killed_count INT NOT NULL,
    survived_count INT NOT NULL,
    mutation_score NUMERIC(5,4) NOT NULL,
    verdict VARCHAR(32) NOT NULL,
    exec_ms NUMERIC(10,2) NOT NULL DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS mutation_survivors (
    survivor_id SERIAL PRIMARY KEY,
    mutation_run_id VARCHAR(64) REFERENCES mutation_gate_runs(mutation_run_id) ON DELETE RESTRICT,
    mutant_id VARCHAR(64) NOT NULL,
    file_path VARCHAR(512) NOT NULL,
    line_no INT NOT NULL,
    operator_type VARCHAR(64) NOT NULL,
    original_snippet TEXT NOT NULL,
    mutated_snippet TEXT NOT NULL,
    is_critical_path BOOLEAN DEFAULT FALSE
);

-- 16. ADLC 2.8 Tiered Evidence-Only Arbitration Sessions & Artifacts
CREATE TABLE IF NOT EXISTS arbitration_sessions (
    session_id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    run_id VARCHAR(64),
    protocol_mode VARCHAR(32) NOT NULL,
    context_sha256 VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL,
    winner_family VARCHAR(64),
    short_circuited BOOLEAN DEFAULT FALSE,
    regression_tests_harvested INT DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS arbitration_artifacts (
    artifact_id SERIAL PRIMARY KEY,
    session_id VARCHAR(64) REFERENCES arbitration_sessions(session_id) ON DELETE RESTRICT,
    round_no SMALLINT NOT NULL,
    author_family VARCHAR(64) NOT NULL,
    target_family VARCHAR(64),
    payload_diff TEXT NOT NULL,
    sandbox_verdict JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_valid_kill BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 17. ADLC 3.0 Progressive Rule Crystallizer & Execution Logs
CREATE TABLE IF NOT EXISTS crystallized_rules (
    rule_id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    tier VARCHAR(32) NOT NULL DEFAULT 'project_local'
        CHECK (tier IN ('project_local', 'stack_domain', 'global_dna')),
    source_type VARCHAR(32) NOT NULL CHECK (source_type IN ('ADVERSARIAL_TEST', 'HITL_REJECT', 'MANUAL')),
    source_ref_id VARCHAR(128) NOT NULL DEFAULT '',
    engine VARCHAR(32) NOT NULL CHECK (engine IN ('PYTEST_REGRESSION', 'REGEX_GUARD', 'PYTHON_AST_GUARD', 'SEMGREP_YAML')),
    rule_payload TEXT NOT NULL,
    rule_sha256 VARCHAR(128) NOT NULL UNIQUE,
    status VARCHAR(32) NOT NULL DEFAULT 'DRAFT'
        CHECK (status IN ('DRAFT', 'SHADOW', 'ACTIVE', 'DEMOTED', 'ARCHIVED')),
    tp_count INT NOT NULL DEFAULT 0,
    fp_count INT NOT NULL DEFAULT 0,
    decay_weight NUMERIC(5,4) NOT NULL DEFAULT 1.0000,
    last_triggered_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    approved_by VARCHAR(128),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_crystallized_rules_active
    ON crystallized_rules (project_id, tier, status)
    WHERE status IN ('SHADOW', 'ACTIVE');

CREATE TABLE IF NOT EXISTS rule_execution_logs (
    exec_id SERIAL PRIMARY KEY,
    rule_id VARCHAR(64) NOT NULL REFERENCES crystallized_rules(rule_id) ON DELETE RESTRICT,
    run_id VARCHAR(64),
    verdict VARCHAR(32) NOT NULL CHECK (verdict IN ('HIT_BLOCKED', 'HIT_SHADOW', 'HIT_WAIVED_FP', 'CLEAN')),
    waive_reason TEXT DEFAULT '',
    exec_ms INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 18. ADLC 3.1 Phase 0 Discovery & Domain Knowledge Squad Artifacts
CREATE TABLE IF NOT EXISTS discovery_artifacts (
    artifact_id SERIAL PRIMARY KEY,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    artifact_kind VARCHAR(64) NOT NULL
        CHECK (artifact_kind IN ('00_COMPETITOR_BENCHMARK', '01_DOMAIN_KNOWLEDGE_PACK', '02_DISCOVERY_BRIEF')),
    status VARCHAR(32) NOT NULL
        CHECK (status IN ('PASSED', 'NEEDS_REVISION', 'BLOCKED')),
    readiness_score NUMERIC(5,2) NOT NULL DEFAULT 0.00,
    content_sha256 VARCHAR(128) NOT NULL,
    markdown_content TEXT NOT NULL DEFAULT '',
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project_id, artifact_kind)
);

CREATE INDEX IF NOT EXISTS idx_discovery_artifacts_project ON discovery_artifacts (project_id, artifact_kind);

-- 19. ADLC 3.2 Pluggable Runner Protocol (Work Orders & Registered External Runners)
CREATE TABLE IF NOT EXISTS registered_runners (
    worker_id VARCHAR(128) PRIMARY KEY,
    runner_type VARCHAR(64) NOT NULL DEFAULT 'cliproxy_openai',
    capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    status VARCHAR(32) NOT NULL DEFAULT 'ONLINE'
        CHECK (status IN ('ONLINE', 'OFFLINE', 'DRAINING')),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_heartbeat_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS work_orders (
    order_id VARCHAR(64) PRIMARY KEY,
    run_id VARCHAR(64) NOT NULL,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    repo_url TEXT NOT NULL DEFAULT '',
    base_branch VARCHAR(128) NOT NULL DEFAULT 'main',
    target_branch VARCHAR(128) NOT NULL DEFAULT '',
    goal TEXT NOT NULL,
    spec_markdown TEXT NOT NULL DEFAULT '',
    allowed_paths JSONB NOT NULL DEFAULT '[]'::jsonb,
    allow_privileged_paths BOOLEAN NOT NULL DEFAULT FALSE,
    verify_commands JSONB NOT NULL DEFAULT '[]'::jsonb,
    assigned_model VARCHAR(128) NOT NULL DEFAULT '',
    assigned_family VARCHAR(64) NOT NULL DEFAULT '',
    reviewer_model VARCHAR(128) NOT NULL DEFAULT '',
    reviewer_family VARCHAR(64) NOT NULL DEFAULT '',
    model_source VARCHAR(32) NOT NULL DEFAULT 'live_proxy',
    status VARCHAR(32) NOT NULL DEFAULT 'QUEUED'
        CHECK (status IN ('QUEUED', 'LEASED', 'SUBMITTED', 'WAITING_HITL', 'APPROVED', 'REJECTED', 'ESCALATED')),
    attempt INT NOT NULL DEFAULT 1,
    max_retries INT NOT NULL DEFAULT 3,
    leased_by VARCHAR(128),
    lease_expires_at TIMESTAMP WITH TIME ZONE,
    context_pack JSONB NOT NULL DEFAULT '{}'::jsonb,
    submission_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    verification_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    diff_sha256 VARCHAR(128) DEFAULT '',
    hitl_approval_id VARCHAR(64),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_work_orders_status_project ON work_orders (status, project_id, created_at);
CREATE INDEX IF NOT EXISTS idx_work_orders_hitl ON work_orders (hitl_approval_id);

-- 20. ADLC 3.3 Autonomous Skill Registry Telemetry & External Skill Proposals
CREATE TABLE IF NOT EXISTS skill_telemetry (
    skill_id VARCHAR(128) PRIMARY KEY,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'SHADOW', 'DEMOTED')),
    applied_count INT NOT NULL DEFAULT 0,
    first_pass_count INT NOT NULL DEFAULT 0,
    retry_count INT NOT NULL DEFAULT 0,
    failure_count INT NOT NULL DEFAULT 0,
    total_tokens_overhead INT NOT NULL DEFAULT 0,
    last_applied_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS skill_proposals (
    proposal_id VARCHAR(64) PRIMARY KEY,
    project_id VARCHAR(128) NOT NULL DEFAULT 'default',
    skill_name VARCHAR(128) NOT NULL,
    role VARCHAR(64) NOT NULL DEFAULT 'general',
    source_repo VARCHAR(256) NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    trust_tier VARCHAR(32) NOT NULL DEFAULT 'COMMUNITY_UNVERIFIED'
        CHECK (trust_tier IN ('OFFICIAL_TRUSTED', 'COMMUNITY_UNVERIFIED')),
    license_verdict VARCHAR(64) NOT NULL DEFAULT 'UNKNOWN',
    safety_passed BOOLEAN NOT NULL DEFAULT FALSE,
    recommended_action VARCHAR(64) NOT NULL DEFAULT 'REQUIRE_HITL_APPROVAL',
    status VARCHAR(32) NOT NULL DEFAULT 'PROPOSED'
        CHECK (status IN ('PROPOSED', 'SHADOW', 'ADOPTED', 'REJECTED', 'BLOCKED')),
    rationale TEXT NOT NULL DEFAULT '',
    approved_by VARCHAR(128),
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (project_id, skill_name, source_repo)
);

CREATE INDEX IF NOT EXISTS idx_skill_proposals_project_status ON skill_proposals (project_id, status);





