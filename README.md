# ADLC — Agentic Development Lifecycle Control Plane

[![CI & Security Gate](https://github.com/nkokkoyit/agentic-dlc/actions/workflows/ci.yml/badge.svg)](https://github.com/nkokkoyit/agentic-dlc/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-v3.3.1-0ea5e9.svg)](#whats-new-in-adlc-33)
[![Zero-Trust](https://img.shields.io/badge/security-Zero--Trust%20%7C%200--Token%20Gates-10b981.svg)](SECURITY.md)

**Turn token-burning, error-prone coding swarms into a Zero-Trust, Self-Crystallizing Software Factory.**

ADLC (**Agentic Development Lifecycle**, v3.3.1) is an enterprise-grade, deterministic **Control Plane** built on FastAPI, Single-Engine PostgreSQL 16 (with enforced Row-Level Security), Redis 7.2, and ephemeral `network=none` Docker sandboxes. It governs multi-model AI coding agents across the entire software lifecycle — optimizing **CPAC (Cost Per Accepted Change)**, eliminating single-vendor confirmation bias, preventing secret/PII exfiltration before egress, and crystallizing expensive LLM lessons into permanent **0-token deterministic gates**.

> **Core Engineering Principle:**
> *"Never pay an LLM (costly, probabilistic) to do what deterministic code (`0 tokens`, `100%` reliable) can do better. Reserve LLMs for three high-leverage jobs: architectural reasoning, cross-vendor adversarial review, and sandboxed code synthesis."*

---

## Measured Highlights

Verified end-to-end against real repositories and live OpenAI-compatible MaaS gateways:

| Metric | Measured Result | How ADLC Achieves It |
| :--- | :--- | :--- |
| **Core Stack Footprint** | **`197.3 MiB` RAM** (4 core containers) | Single-Engine PostgreSQL 16 Hybrid Vector + FTS (`tsvector`) + Real RLS (`NOBYPASSRLS`) — ChromaDB eliminated (`-28%` RAM) |
| **Code & Test Generation Cost** | **`-98.34%`** (`60.2×` cheaper, `1.70×` faster) | 3-Layer FinOps routing sends 70–80% of high-frequency TDD/lint tasks to `code_small` instead of frontier models |
| **Prompt-Cache Efficiency** | **`99.60%` Cache Hit** → **`-74.04%`** Turn-2 cost | Redis R3 SHA-256 prefix guard (24h TTL) detects prompt-prefix mutations before they bust provider caches |
| **Enterprise Monthly Bill (50 Devs)** | **`$287.7` → `$7.8` / mo (`-97.3%`)** | CPAC drops from `$1.511/PR` to **`$0.029/PR`**; Accept Rate increases from `68%` to **`96%`** (modeled in interactive simulator) |
| **Live H2H Benchmark vs. Agent Team** | **`-59.23%` cost** · **`118.8×` faster gates** | 5-scenario live benchmark (`scripts/benchmark_adlc_vs_agent_team.py`): `0/4` vs `4/4` secret/PII leaks |
| **3-Vendor Anti-Bias Debate** | **`$0.0082` · `11.2s` / round** | Mandatory 3-provider separation (`Anthropic` ≠ `Google` ≠ `OpenAI`) + Move 37 Challenger + Round-2 Guard |

---

## Why Enterprise Agentic Coding Swarms Fail

Most multi-agent coding setups break in production due to four structural failure modes:

1. **Token Burn & Infinite Rework Loops:** Routing every lint fix, unit test, and boilerplate edit to frontier reasoning models while dynamic prompts silently bust prompt caching (`~38%` of tokens wasted on retries and noise).
2. **Self-Confirmation Bias & Reward Hacking:** Asking the same model family to write code and review itself creates false consensus; agents can also write shallow tests to game line coverage (`~32%` revert rate).
3. **"Trust the System Prompt" Security:** Relying on natural-language prompt instructions to prevent secret/PII exfiltration or enforce access boundaries fails reliably under real-world edge cases.
4. **Workspace Collisions & Brownfield Amnesia:** Agents sharing mutable containers overwrite each other's files or unknowingly delete historical hotfixes (*Chesterton's Fence*) in mature codebases.

ADLC solves all four by placing a **fail-closed, 0-token Control Plane (Layer A)** in front of decoupled, pluggable **Execution Runners & LLMs (Layer B)**.

---

## Architecture Overview

ADLC separates **Governance & Verification ("The Brain")** from **Code Execution ("The Hands")** via a strict Zero-Overlap boundary:

```mermaid
flowchart LR
    PO["Product Owner / Tech Lead"] -->|"Topology-First HITL (Anti-TOCTOU + Proof-of-Understanding)"| CP["ADLC 3.3 Control Plane (FastAPI Non-Root UID 1000)"]
    CP -->|"Phase 0: Discovery Squad + Goldfish Spec Gate + Git Archaeology"| GW["OpenAI-Compatible MaaS Gateway (/v1)"]
    GW --> P["Planner (Anthropic)"]
    GW --> S["SecOps Red-Team (Google)"]
    GW --> A["Arbitrator (OpenAI)"]
    GW --> W["Code Small Worker (Fast Tier)"]
    CP -->|"Hot-Path: Atomic Budget Guard + R3 Prefix Guard (24h)"| RED[("Redis 7.2 AOF noeviction")]
    CP -->|"Single-Engine ACID: Hybrid Vector+FTS + FORCE RLS + AST + Rules + Audit"| PG[("PostgreSQL 16 (ON DELETE RESTRICT)")]
    CP -->|"Work Orders + Scoped Skills + 0-Token Gates"| RUN["Pluggable Runners (CLIProxy / Claude Code / Codex / Aider)"]
    CP -->|"Ephemeral Verify (:ro Verifier, network=none)"| SBX["Docker Socket Proxy -> Hardened Sandbox"]
```

---

## Core Capabilities

### 1. Three-Layer FinOps Engine (`app/maas_router.py`)
ADLC optimizes **CPAC (Cost Per Accepted Change)** rather than raw token count:
- **Layer 1 — Role-Based Heterogeneous Routing:** Queries `/v1/models` on any OpenAI-compatible gateway (CLIProxyAPI, LiteLLM, OpenRouter, etc.), filters non-chat models (`tab_*`, `*-image`, `embedding`, `tts`), and routes 70–80% of iterative loops to fast/low-cost `code_small` models while reserving frontier models for architecture and red-teaming.
- **Layer 2 — R3 Prompt Cache Discipline:** Hashes prompt prefixes (`SHA-256`) per `(run_id, role, channel)` in Redis to catch accidental prefix drift and preserve append-only provider cache hits.
- **Layer 3 — Atomic Redis Runtime Budget Guard:** Enforces per-run USD and token ceilings atomically:
  - `< 80%`: standard model roster.
  - `80% – 99.9%`: **Graceful Downgrade** to `code_small` so runs finish without hard crashes.
  - `>= 100%`: **Hard Stop (`HTTP 429`)** and automatic Tier 3 HITL `budget_topup` ticket — eliminating overnight bill shocks.

### 2. Cross-Model Anti-Bias Triad & Move 37 (`app/decision_engine.py`, `app/evidence_court.py`)
- Enforces **3 independent provider families** across `Planner` (Proposer), `SecOps` (Red-Team), and `Arbitrator` (Judge).
- **Move 37 Challenger:** Generates an unconventional architectural alternative on Tier 2 decisions to escape local optima.
- **Round-2 Guard & Evidence-Only Arbitration Court:** Blocks premature consensus when top MCDA scores are close (`margin < 0.80`), enforces blind proposals and a 3-condition Anti-Troll Gate, and harvests winning adversarial tests straight into the regression suite.

### 3. Zero-Token Deterministic Gates
Before spending a single review token, ADLC runs deterministic verification pipelines:
- **Full-Stack AST Blast Radius (`app/memory.py`):** Builds call graphs across Python and JS/TS to measure exact change impact.
- **DAG Disjoint Path Ownership (`app/dag_planner.py`):** Rejects (`HTTP 400`) parallel tasks with overlapping directory/file ownership.
- **Contract Parity & Spec-Drift Verifier (`app/contract_parity.py`):** Cross-checks Backend routes, OpenAPI schemas, and Frontend API calls at 0 tokens.
- **Diff-Targeted AST Mutation Gate (`app/mutation_gate.py`):** Injects high-impact AST mutations on modified lines (up to 12 mutants, 0 tokens) to expose weak tests and AI reward hacking.
- **Reverse-Spec Git Archaeology (`app/archaeology.py`):** Mines `git log --numstat` churn/revert hotspots and implicit co-change couplings into a compact `< 300`-token Pre-Flight Dossier.
- **Stateless Goldfish Spec Gate (`app/spec_gate.py`):** Blocks ambiguous specifications (`HTTP 422`) before DAG execution and runs a context-isolated comprehension check.

### 4. Zero-Trust Defense-in-Depth (`app/auth.py`, `app/policy_engine.py`, `app/sandbox_runner.py`)
- **Fail-Closed 3-Role RBAC:** Constant-time (`hmac.compare_digest`) Bearer keys separating `worker`, read-only `verifier` (`:ro` — cannot tamper with code to fake passing tests), and `human_admin`.
- **0-Token Pre-Egress PII & Secret Redactor:** Scans full payloads (`system_prompt`, `user_prompt`, `messages[]`) to redact AWS keys, JWTs, PEM private keys, DB URIs with passwords, national IDs, phone numbers, and emails into `[REDACTED_*]` before any request leaves the control plane.
- **Hardened Execution Isolation:** Non-root containers (`UID 1000:1000`, `cap_drop: [ALL]`, `no-new-privileges:true`), least-privilege `docker-socket-proxy`, per-run Docker `VolumeOptions.Subpath` (`0750/0640`), and `network=none` ephemeral sandboxes.
- **Immutable Governance & Multi-Project Isolation:** PostgreSQL 16 `ON DELETE RESTRICT` audit tables + enforced `FORCE ROW LEVEL SECURITY` under non-superuser role `adlc_app`.

### 5. Self-Crystallizing Closed-Loop Learning (`app/rule_crystallizer.py`)
Instead of relying on static `CLAUDE.md` prompt notes that bloat every context window:
- **Scoped R7 Gotchas & Earned Autonomy:** Human `REJECT` decisions in Tier 3 HITL (locked with Anti-TOCTOU `diff_sha256` + 24h TTL) automatically mint domain-scoped Gotchas injected into future DAGs and increment override counters — automatically demoting autonomy from `tier_2` to `tier_3` if overrides exceed `5%`, models change, or grants expire (30 days).
- **3-Tier Progressive Rule Crystallizer:** Promotes recurring failures into permanent 0-token static rules (`PYTEST_REGRESSION` → `PYTHON_AST_GUARD`/`REGEX_GUARD` → `SEMGREP_YAML`), verified through 3 deterministic gates (`TP`, `TN`, `HEAD FP <= 5%`) and governed by dual-axis decay (`Precision < 0.85` → `DEMOTED`, `> 180d` unused → `ARCHIVED`).

### What's New in ADLC 3.1 – 3.3.1
- **ADLC 3.1 — Phase 0 Discovery & Domain Knowledge Squad (`app/discovery_squad.py`):** Deterministic OSS license allowlist checks and privacy/biometric compliance gates before engineering begins (automatically bypassed at 0 tokens for hotfix runs).
- **ADLC 3.2 — Pluggable Runner Protocol (`app/work_order_broker.py`, `runners/cliproxy_runner/`):** Decouples ADLC Brain from execution workers. Lease typed Work Orders (`POST /workers/lease`) and execute with the bundled `cliproxy_openai` driver or wrap external CLI agents (`Claude Code`, `Codex CLI`, `OpenCode`, `Aider`) via the `external_cli` driver on isolated `adlc/<order_id>` branches.
- **ADLC 3.3 / 3.3.1 — Autonomous Role Skill Registry & Live PG16 Hardening (`app/skill_registry.py`, `skills/`):** Open `SKILL.md` registry with progressive disclosure (injects compact `Doer Guide` to Runners and `Verifier Checklist` to Cross-Family Reviewers), Zero-Trust Skill Hunter supply-chain/prompt-injection scanning, `read_file` pagination, timeout guards, and resilient `429/5xx/524` backoff.

---

## Interactive Simulators & Benchmarks

Explore self-contained HTML dashboards (light/dark mode, zero external backend required) in [`docs/simulators/`](docs/simulators/):

| Simulator | File | What You Can Explore |
| :--- | :--- | :--- |
| **Simulators Hub** | [`docs/simulators/index.html`](docs/simulators/index.html) | Central launcher with live metrics overview |
| **Workflow & Thinking X-Ray** | [`docs/simulators/adlc_workflow_simulator.html`](docs/simulators/adlc_workflow_simulator.html) | Step-by-step interactive 2-layer architecture trace (0-Token Gates vs. LLM Reasoning) |
| **Token & FinOps Calculator** | [`docs/simulators/adlc_token_consumption_simulator.html`](docs/simulators/adlc_token_consumption_simulator.html) | Tune features, hotfixes, TDD loops, context size & cache hits for 10 / 50 / 250-dev orgs |
| **Live H2H Benchmark** | [`docs/simulators/adlc_vs_agent_team_benchmark.html`](docs/simulators/adlc_vs_agent_team_benchmark.html) | 5-scenario head-to-head comparison: Single-Vendor Agent Team vs. ADLC Control Plane |

Launch locally in one command:

```bash
python3 -m http.server 8099 -d docs/simulators
# Open http://127.0.0.1:8099/index.html
```

---

## Quick Start

### 1. Configure Environment

```bash
git clone https://github.com/nkokkoyit/agentic-dlc.git
cd agentic-dlc
cp .env.example .env
```

Edit `.env` to set:
- Strong random values for `ADLC_WORKER_API_KEY`, `ADLC_VERIFIER_API_KEY`, `ADLC_ADMIN_API_KEY`, and PostgreSQL/Redis passwords.
- `CLIPROXY_BASE_URL` pointing to any OpenAI-compatible `/v1` gateway (e.g., local `--profile local-cliproxy`, LiteLLM, OpenRouter, or your self-hosted gateway) and export `CLIPROXY_API_KEY`.

### 2. Start the Zero-Trust Control Plane (Docker Compose)

```bash
docker compose up -d --build
curl -fsS http://127.0.0.1:18080/health | jq .
```

Optional Compose profiles:
- `--profile runner` — starts the decoupled `adlc-cliproxy-runner` worker alongside the Brain.
- `--profile local-cliproxy` — starts a local self-hosted CLIProxyAPI gateway on `127.0.0.1:8317`.
- `--profile legacy-chroma` — optional legacy ChromaDB container (default is Single-Engine PostgreSQL 16 via `ADLC_VECTOR_BACKEND=postgres`).

### 3. Run Quality, Security & Governance Tests Locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt ruff bandit

# Static lint
ruff check app runners tests scripts

# SAST security gate (0 Medium/High findings)
bandit -r app runners -ll

# Deterministic Control Plane test suite (v2.2 -> v3.3)
ADLC_LAZY_INIT=1 pytest \
  tests/test_adlc_v22_security_finops.py \
  tests/test_adlc_v22_hitl_dag_ci.py \
  tests/test_adlc_v24_egm_learning.py \
  tests/test_adlc_v30_self_crystallizing.py \
  tests/test_adlc_v31_discovery_squad.py \
  tests/test_adlc_v32_runner_protocol.py \
  tests/test_adlc_v33_skill_registry.py -v
```

---

## Repository Structure

```text
agentic-dlc/
├── app/                          # ADLC 3.3 Control Plane ("The Brain")
│   ├── main_orchestrator.py      # FastAPI app: Runs, HITL, Gates, Broker & /metrics
│   ├── auth.py                   # Fail-closed 3-role RBAC (worker / verifier / human_admin)
│   ├── config.py                 # Pydantic settings & OpenAI-compatible gateway resolver
│   ├── maas_router.py            # FinOps 3-layer router, auto-roster, R3 cache & budget guard
│   ├── policy_engine.py          # 0-token PII/secret redactor & risk tier policy evaluator
│   ├── memory.py                 # Single-Engine PostgreSQL 16 Hybrid Vector+FTS+RLS & AST graph
│   ├── dag_planner.py            # Disjoint file-ownership DAG planner & Gotcha injector
│   ├── decision_engine.py        # Cross-model Anti-Bias Triad, Move 37 & Round-2 Guard
│   ├── evidence_court.py         # Tiered Evidence-Only Arbitration Court & Anti-Troll Gate
│   ├── spec_gate.py              # Stateless Goldfish Spec Gate (0-token + context-isolated check)
│   ├── mutation_gate.py          # Diff-targeted 0-token AST Mutation Gate
│   ├── archaeology.py            # Reverse-Spec Git Archaeology & Pre-Flight Dossier
│   ├── rule_crystallizer.py      # 3-tier static rule crystallizer & dual-axis decay
│   ├── contract_parity.py        # 0-token Backend <-> OpenAPI <-> Frontend parity gate
│   ├── discovery_squad.py        # ADLC 3.1 Phase 0 Discovery, OSS license & privacy gates
│   ├── work_order_broker.py      # ADLC 3.2 Pluggable Runner Work Order broker & verifier
│   ├── skill_registry.py         # ADLC 3.3 Role Skill Registry & Zero-Trust Skill Hunter
│   ├── sandbox_runner.py         # Ephemeral network=none Docker sandbox & :ro verifier
│   └── smoke_ui.py               # Built-in diagnostic & smoke-test UI
├── runners/cliproxy_runner/      # ADLC 3.2 Standalone Pluggable Runner ("The Hands")
├── skills/                       # Open SKILL.md library (Progressive Disclosure)
├── policies/adlc_policy.yaml     # Risk tier, autonomy decay & FinOps guardrails
├── init-db.sql                   # PostgreSQL 16 schema (FORCE RLS + ON DELETE RESTRICT)
├── docs/simulators/              # Self-contained interactive HTML simulators & benchmarks
├── scripts/                      # Live H2H benchmark & custom end-to-end scenario runners
└── tests/                        # Unit, security, FinOps, HITL, RLS & protocol test suites
```

---

## Security & Contributing

- **Security:** See [SECURITY.md](SECURITY.md) for private vulnerability reporting and production hardening guidance.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, CI requirements, and guidelines on adding new 0-token gates, skills, or runner drivers.
- **License:** Distributed under the [Apache License 2.0](LICENSE).
