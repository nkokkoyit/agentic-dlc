# Contributing to ADLC

Thank you for your interest in contributing to **ADLC (Agentic Development Lifecycle)**!

## Core Engineering Principle

> *"Never pay an LLM (costly, probabilistic) to do what deterministic code (`0 tokens`, `100%` reliable) can do better. Reserve LLMs for architectural reasoning, cross-family adversarial critique, and sandboxed code synthesis."*

When proposing a new gate, skill, or runner feature, prefer **deterministic 0-token checks** whenever possible.

## Local Development Setup

```bash
git clone https://github.com/nkokkoyit/agentic-dlc.git
cd agentic-dlc

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt ruff bandit
```

## Required Quality & Security Gates

Before opening a Pull Request, all three CI gates must pass cleanly:

```bash
# 1. Static lint
ruff check app runners tests scripts

# 2. SAST security gate (0 Medium/High findings)
bandit -r app runners -ll

# 3. Deterministic unit & governance test suite
ADLC_LAZY_INIT=1 pytest \
  tests/test_adlc_v22_security_finops.py \
  tests/test_adlc_v22_hitl_dag_ci.py \
  tests/test_adlc_v24_egm_learning.py \
  tests/test_adlc_v30_self_crystallizing.py \
  tests/test_adlc_v31_discovery_squad.py \
  tests/test_adlc_v32_runner_protocol.py \
  tests/test_adlc_v33_skill_registry.py -v
```

## Adding New Skills (`skills/<skill-name>/SKILL.md`)

ADLC 3.3 follows the open Agent Skills format (`SKILL.md` with YAML frontmatter). New skills should:
- Include clear `Doer Guide` and `Verifier Checklist` sections for Progressive Disclosure.
- Avoid hardcoded private endpoints, credentials, or prompt-injection patterns.
- Pass `tests/test_adlc_v33_skill_registry.py`.

## Pull Request Guidelines

- Keep PRs focused and small (avoid mixing refactors with new features).
- Add unit tests covering both happy paths and fail-closed security edge cases.
- Never commit `.env` files, real API keys, or private hostnames.
- By submitting a contribution, you agree that it will be licensed under the **Apache License 2.0**.
