---
name: cloudflare-edge-zero-trust
description: Edge security, Zero-Trust Access, trusted proxy headers, WAF/rate-limiting, and HTTP security headers aligned with cloudflare/skills. Use when touching reverse proxies, Cloudflare Workers/Pages, gateway routing, CORS, CSP, HSTS, or webhook ingestion.
compatibility: adlc>=3.3, agent-skills-spec>=1.0
metadata:
  role: security
  version: "1.0.0"
  source_ref: "https://github.com/cloudflare/skills"
  license: "MIT"
  risk_tier: "high"
  triggers: "cloudflare,worker,wrangler,edge,waf,ratelimit,headers,hsts,csp,permissions-policy,x-forwarded-for,webhook,hmac,gateway,cliproxy"
  path_globs: "wrangler*,nginx*,app/maas_router.py,src/server/main.py,docker-compose.yml"
---

# Cloudflare Edge & Zero-Trust Hardening

## Doer Guide
- Never trust `X-Forwarded-For`, `CF-Connecting-IP`, or `X-Real-IP` unless verified behind a trusted edge proxy; verify Cloudflare Access JWTs (`Cf-Access-Jwt-Assertion`) against JWKS + audience (`aud`).
- Enforce strict HTTP response headers: `Content-Security-Policy` (no `unsafe-inline` scripts), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and least-privilege `Permissions-Policy`.
- Protect webhooks and gateway callbacks with HMAC-SHA256 signature verification + timestamp replay window (<= 5 minutes).
- Apply explicit outbound timeouts, bounded retries with exponential backoff only on 429/5xx, and never forward internal virtual tokens to untrusted hosts.

## Verifier Checklist
- Verify no wildcard CORS (`*`) combined with `allow_credentials=True`.
- Verify proxy/gateway headers do not leak internal secrets or trust unauthenticated client-forged IP/identity headers.
- Verify HTTP security headers (`CSP`, `Permissions-Policy`, `X-Content-Type-Options`) remain intact and are not relaxed without justification.
