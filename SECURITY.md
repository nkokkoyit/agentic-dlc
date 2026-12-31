# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `3.3.x` | Yes |
| `3.0.x – 3.2.x` | Security fixes only |
| `< 3.0.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a security issue in ADLC (such as RBAC bypass, sandbox escape, PII/secret redaction bypass, RLS isolation leak, or HITL anti-TOCTOU flaw), please report it privately using **GitHub Private Vulnerability Reporting** under the **Security → Advisories** tab of this repository.

Please include:
1. A clear description of the vulnerability and its potential impact.
2. Minimal reproduction steps or a proof-of-concept test case.
3. Affected component(s) and commit/tag version.

We aim to acknowledge reports within **48 hours** and provide a remediation plan or patch as quickly as possible.

## Deployment Hardening Checklist

When self-hosting ADLC in staging or production, always verify:
- Replace every default credential in `.env` (`ADLC_WORKER_API_KEY`, `ADLC_VERIFIER_API_KEY`, `ADLC_ADMIN_API_KEY`, PostgreSQL & Redis passwords) with high-entropy secrets (`>= 32` random bytes).
- Keep all host port bindings restricted to `127.0.0.1` or place behind an authenticated reverse proxy with TLS.
- Never mount `/var/run/docker.sock` directly into the orchestrator; always route through `docker-socket-proxy` with minimal API permissions.
- Keep `ADLC_VECTOR_BACKEND=postgres` with `FORCE ROW LEVEL SECURITY` enabled on the non-superuser `adlc_app` role.
