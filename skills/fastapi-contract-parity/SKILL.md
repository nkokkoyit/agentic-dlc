---
name: fastapi-contract-parity
description: Strict FastAPI backend engineering with Pydantic validation, OpenAPI contract parity, and backward-compatible API evolution. Use when adding or modifying REST routes, request/response models, or OpenAPI docs.
compatibility: adlc>=3.3, agent-skills-spec>=1.0
metadata:
  role: backend
  version: "1.0.0"
  source_ref: "https://github.com/nkokkoyit/adlc-2.1"
  license: "MIT"
  risk_tier: "medium"
  triggers: "fastapi,api,endpoint,route,openapi,pydantic,contract,rest,http,json,backend,server"
  path_globs: "app/main_orchestrator.py,src/server/main.py,docs/openapi_contract.md,scripts/check_contract_parity.py"
---

# FastAPI Contract Parity & Resilient API Design

## Doer Guide
- Define explicit Pydantic request schemas with sane defaults, length/range bounds, and clean `400`/`404`/`409` HTTPException error codes.
- Keep 100% parity across Backend routes, `docs/openapi_contract.md`, and Frontend callers whenever adding or renaming endpoints.
- Preserve backward compatibility for existing route signatures and version assertions unless a breaking change is explicitly approved.
- Never swallow unexpected errors silently (`except Exception: pass`); catch specific exception types and return structured error payloads.

## Verifier Checklist
- Confirm every new route is documented in the OpenAPI contract (if the repo tracks one) and wired cleanly without breaking existing contract tests.
- Confirm error handling uses narrow exception classes and returns consistent JSON error structures.
- Confirm input validation rejects malformed or out-of-range payloads cleanly with `400`/`422`.
