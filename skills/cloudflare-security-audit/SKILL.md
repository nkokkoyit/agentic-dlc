---
name: cloudflare-security-audit
description: Trust-boundary, proof-driven security engineering and diff review methodology modeled after cloudflare/security-audit-skill. Use when modifying authentication, authorization, API endpoints, proxy/edge headers, webhooks, file/path handling, secrets, or user-controlled inputs.
compatibility: adlc>=3.3, agent-skills-spec>=1.0
metadata:
  role: security
  version: "1.0.0"
  source_ref: "https://github.com/cloudflare/security-audit-skill"
  license: "MIT"
  risk_tier: "high"
  triggers: "security,auth,jwt,rbac,token,cors,csp,xss,sqli,ssrf,idor,webhook,secret,pii,nd13,proxy,permission,audit"
  path_globs: "app/auth.py,app/policy_engine.py,app/work_order_broker.py,src/server/main.py,src/server/ai_graders*,**/auth*,**/security*"
---

# Cloudflare-Style Trust-Boundary Security Audit

## Doer Guide
- Map every trust boundary before coding: identify the **principal** (unauthenticated, user, worker, admin), **attacker-controlled inputs**, and **protected resources**.
- Enforce **fail-closed** authorization at the server boundary on every protected route; never rely on UI checks or client-supplied role/tenant claims.
- Use **constant-time comparison** (`hmac.compare_digest`) for tokens, webhook signatures, and secrets; never log credentials, bearer headers, or raw PII/biometrics.
- Validate and canonicalize all file paths with `Path.resolve().is_relative_to(root)` and block SSRF targets (loopback/link-local/metadata IPs) on outbound fetches.
- Apply **smallest effective fix** without widening permissions, disabling CSP/SAST rules, or bypassing existing guards.

## Verifier Checklist
- **Evidence-only rule (Cloudflare Diff Review Mode):** A security finding is ONLY valid if it proves a concrete trust-boundary violation with (1) attacker-controlled input, (2) reachable code path, (3) missing guard elsewhere, and (4) real security outcome. Do NOT report speculative or unverified issues.
- Confirm every new/changed endpoint has explicit RBAC/auth dependency and rejects unauthorized callers fail-closed.
- Confirm untrusted user input is delimited or parameterized (SQL params, DOM `textContent`, `<CANDIDATE_SUBMISSION_DATA>` prompt-injection delimiters).
- Confirm zero hardcoded secrets, tokens, private keys, or raw biometric/PII storage violations (NĐ 13/2023).
