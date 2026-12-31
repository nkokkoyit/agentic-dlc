---
name: adversarial-mutation-qa
description: High-signal adversarial testing and anti-reward-hacking QA practices. Use when writing unit/integration tests, verifying bug fixes, or hardening critical business/scoring logic.
compatibility: adlc>=3.3, agent-skills-spec>=1.0
metadata:
  role: qa
  version: "1.0.0"
  source_ref: "https://github.com/nkokkoyit/adlc-2.1"
  license: "MIT"
  risk_tier: "medium"
  triggers: "test,pytest,qa,verify,mutation,regression,edge,boundary,scoring,rubric,coverage,ci"
  path_globs: "tests/**,**/test_*.py,scripts/check_*.py"
---

# Adversarial & Mutation-Resilient QA Engineering

## Doer Guide
- Test **both happy paths and hostile/boundary cases**: empty inputs, off-by-one thresholds (e.g., `pass_threshold - 1` vs `pass_threshold`), invalid types (e.g., `bool` passed as `int`), unauthorized callers, and tamper/TOCTOU mismatches.
- Avoid tautological or vacuous assertions (`assert res is not None` alone): assert concrete domain invariants that MUST fail if core logic is inverted or deleted (mutation-killable tests).
- Keep tests deterministic, isolated from host state (`tmp_path`, clean env), and fast without hitting flaky external services in unit suites.

## Verifier Checklist
- Confirm every new branch of business logic or bug fix has at least one positive test and one negative/boundary test.
- Confirm tests actually execute the real implementation under test rather than mocking away the logic being verified.
- Confirm zero flaky sleeps, zero leftover temp artifacts in the git working tree, and clean `ruff`/`bandit`/`pytest` exit 0.
