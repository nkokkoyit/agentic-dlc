---
name: postgres-safe-migrations-rls
description: Production PostgreSQL 16 schema design, reversible Alembic migrations, Row-Level Security (RLS), and lock-safe queue leasing. Use when modifying SQL schemas, init-db.sql, Alembic migrations, db.py, or memory.py persistence queries.
compatibility: adlc>=3.3, agent-skills-spec>=1.0
metadata:
  role: backend
  version: "1.0.0"
  source_ref: "https://github.com/nkokkoyit/adlc-2.1"
  license: "MIT"
  risk_tier: "high"
  triggers: "postgres,postgresql,sql,alembic,migration,schema,rls,database,db,index,transaction,queue,lease,sqlite"
  path_globs: "init-db.sql,app/memory.py,alembic/**,src/server/db.py,**/*.sql"
---

# PostgreSQL Safe Migrations, Parameterized SQL & Concurrency

## Doer Guide
- Write 100% static, parameterized SQL (`%s` / `:param`); never interpolate variables or f-strings into SQL clauses (avoids SQLi and Bandit B608).
- Every Alembic migration MUST implement reversible `upgrade()` and `downgrade()` tested on a clean database roundtrip; keep dual-backend SQLite/PG compatibility where required.
- Use `FOR UPDATE SKIP LOCKED` for multi-worker queue leasing and `ON CONFLICT ... DO UPDATE` for idempotent upserts.
- Add targeted indexes for hot `(project_id, status)` / foreign-key lookups and enforce `CHECK` constraints for enum state machines.
- Preserve atomic deletion/cleanup across all tenant/user tables (avoid orphaned PII rows).

## Verifier Checklist
- Confirm zero string-formatted SQL queries (`f"SELECT..."`, `%` formatting) in Python DB modules.
- Confirm schema changes are synchronized between `init-db.sql`, startup migrations, and Alembic revisions.
- Confirm enum `CHECK` constraints match application constants and `downgrade()` cleanly reverses `upgrade()`.
