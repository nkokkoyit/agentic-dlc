import ast
import hashlib
import json
import math
import re
import unicodedata
from datetime import UTC, datetime, timedelta
from typing import Any

import chromadb
import psycopg2
import psycopg2.extras
import redis
from psycopg2 import sql as pg_sql

_R7_ABSOLUTE_RULE_RE = re.compile(r"\b(?:never|always|do\s+not\s+ever|bat\s+buoc\s+luon)\b", re.IGNORECASE)


def _normalize_text(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text.lower())
    stripped = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9_#\s]", " ", stripped)


class BilingualHashEmbedder:
    """Fast, zero-download deterministic embedding (words + bigrams + char 3-grams) for VI/EN RAG."""

    DIM = 256

    def __call__(self, input: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in input:
            vec = [0.0] * self.DIM
            norm = _normalize_text(text)
            tokens = [t for t in norm.split() if len(t) >= 2]
            features: list[tuple[str, float]] = []
            for t in tokens:
                features.append((f"w:{t}", 2.0))
                if len(t) >= 4:
                    for i in range(len(t) - 2):
                        features.append((f"c:{t[i:i+3]}", 0.5))
            for i in range(len(tokens) - 1):
                features.append((f"b:{tokens[i]}_{tokens[i+1]}", 1.5))

            for feat, weight in features:
                digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=4).digest()
                h = int.from_bytes(digest, "little")
                idx = h % self.DIM
                sign = 1.0 if (h & 1) == 0 else -1.0
                vec[idx] += sign * weight

            mag = math.sqrt(sum(v * v for v in vec)) or 1.0
            vectors.append([v / mag for v in vec])
        return vectors


class RedisEventBus:
    """Append-only Shared Board (Redis Streams) + Working Memory."""

    STREAM_KEY = "adlc:shared_board"

    def __init__(self, host: str, port: int, password: str):
        self.client = redis.Redis(
            host=host,
            port=port,
            password=password,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=5,
        )

    def ping(self) -> bool:
        return bool(self.client.ping())

    def get_config_summary(self) -> dict[str, Any]:
        return {
            "appendonly": self.client.config_get("appendonly").get("appendonly"),
            "maxmemory_policy": self.client.config_get("maxmemory-policy").get("maxmemory-policy"),
        }

    def publish_event(
        self,
        *,
        run_id: str,
        actor: str,
        event_type: str,
        payload: dict[str, Any],
        stream: str | None = None,
    ) -> str:
        stream_name = stream or self.STREAM_KEY
        fields = {
            "run_id": run_id,
            "actor": actor,
            "event_type": event_type,
            "ts": datetime.now(UTC).isoformat(),
            "payload": json.dumps(payload, ensure_ascii=False),
        }
        return str(self.client.xadd(stream_name, fields))

    def ensure_consumer_group(self, group: str, stream: str | None = None) -> None:
        stream_name = stream or self.STREAM_KEY
        try:
            self.client.xgroup_create(stream_name, group, id="0", mkstream=True)
        except redis.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def read_group(
        self, *, group: str, consumer: str, count: int = 20, stream: str | None = None
    ) -> list[dict[str, Any]]:
        stream_name = stream or self.STREAM_KEY
        self.ensure_consumer_group(group, stream_name)
        resp = self.client.xreadgroup(group, consumer, {stream_name: ">"}, count=count)
        items: list[dict[str, Any]] = []
        for _, entries in resp:
            for msg_id, fields in entries:
                items.append(
                    {
                        "id": msg_id,
                        "run_id": fields.get("run_id"),
                        "actor": fields.get("actor"),
                        "event_type": fields.get("event_type"),
                        "ts": fields.get("ts"),
                        "payload": json.loads(fields.get("payload", "{}")),
                    }
                )
        return items

    def ack(self, group: str, msg_ids: list[str], stream: str | None = None) -> int:
        if not msg_ids:
            return 0
        return int(self.client.xack(stream or self.STREAM_KEY, group, *msg_ids))

    def set_working_state(self, run_id: str, state: dict[str, Any], ttl_sec: int = 3600) -> None:
        self.client.setex(f"adlc:working:{run_id}", ttl_sec, json.dumps(state, ensure_ascii=False))

    def get_working_state(self, run_id: str) -> dict[str, Any] | None:
        raw = self.client.get(f"adlc:working:{run_id}")
        return json.loads(raw) if raw else None

    # --- ADLC 2.2: Redis-Backed R3 Prompt-Cache Prefix Guard (TTL 24h) ---
    def check_and_set_prefix_hash(
        self,
        *,
        run_id: str,
        role: str,
        channel: str,
        digest: str,
        ttl_sec: int = 86400,
    ) -> bool:
        """Store prefix SHA-256 with TTL and return True iff a prior hash existed and changed."""
        key = f"adlc:prefix:{run_id}:{role}:{channel}"
        prev = self.client.get(key)
        self.client.setex(key, ttl_sec, digest)
        return prev is not None and prev != digest

    # --- ADLC 2.2: Atomic Runtime FinOps Budget Counters per run_id ---
    def get_run_budget_usage(self, run_id: str) -> dict[str, Any]:
        key = f"adlc:budget:{run_id}"
        raw = self.client.hgetall(key) or {}
        tokens_used = int(raw.get("tokens_used", 0))
        cost_micro_usd = int(raw.get("cost_micro_usd", 0))
        topup_tokens = int(raw.get("topup_tokens", 0))
        topup_micro_usd = int(raw.get("topup_micro_usd", 0))
        return {
            "tokens_used": tokens_used,
            "cost_usd_used": round(cost_micro_usd / 1_000_000.0, 6),
            "topup_tokens": topup_tokens,
            "topup_usd": round(topup_micro_usd / 1_000_000.0, 6),
        }

    def add_run_budget_usage(
        self,
        *,
        run_id: str,
        tokens: int,
        cost_usd: float,
        ttl_sec: int = 86400,
    ) -> dict[str, Any]:
        key = f"adlc:budget:{run_id}"
        micro = round(max(0.0, cost_usd) * 1_000_000)
        pipe = self.client.pipeline()
        pipe.hincrby(key, "tokens_used", max(0, int(tokens)))
        pipe.hincrby(key, "cost_micro_usd", micro)
        pipe.expire(key, ttl_sec)
        pipe.execute()
        return self.get_run_budget_usage(run_id)

    def grant_run_budget_topup(
        self,
        *,
        run_id: str,
        extra_tokens: int,
        extra_usd: float,
        ttl_sec: int = 86400,
    ) -> dict[str, Any]:
        key = f"adlc:budget:{run_id}"
        micro = round(max(0.0, extra_usd) * 1_000_000)
        pipe = self.client.pipeline()
        pipe.hincrby(key, "topup_tokens", max(0, int(extra_tokens)))
        pipe.hincrby(key, "topup_micro_usd", micro)
        pipe.expire(key, ttl_sec)
        pipe.execute()
        return self.get_run_budget_usage(run_id)

    # --- ADLC 2.4: Multi-Project FinOps Budget Tracking per project_id ---
    def get_project_budget_usage(self, project_id: str) -> dict[str, Any]:
        key = f"adlc:project_budget:{project_id}"
        raw = self.client.hgetall(key) or {}
        tokens_used = int(raw.get("tokens_used", 0))
        cost_micro_usd = int(raw.get("cost_micro_usd", 0))
        runs_count = int(raw.get("runs_count", 0))
        return {
            "project_id": project_id,
            "tokens_used": tokens_used,
            "cost_usd_used": round(cost_micro_usd / 1_000_000.0, 6),
            "runs_count": runs_count,
        }

    def add_project_budget_usage(
        self,
        *,
        project_id: str,
        tokens: int,
        cost_usd: float,
        increment_run: bool = False,
        ttl_sec: int = 86400 * 30,
    ) -> dict[str, Any]:
        key = f"adlc:project_budget:{project_id}"
        micro = round(max(0.0, cost_usd) * 1_000_000)
        pipe = self.client.pipeline()
        pipe.hincrby(key, "tokens_used", max(0, int(tokens)))
        pipe.hincrby(key, "cost_micro_usd", micro)
        if increment_run:
            pipe.hincrby(key, "runs_count", 1)
        pipe.expire(key, ttl_sec)
        pipe.execute()
        return self.get_project_budget_usage(project_id)


class VectorGotchaStore:
    """Long-Term Semantic Memory (ChromaDB) for 3-Tier Federated R7-Scoped Gotchas & RCA patterns."""

    COLLECTION_NAME = "adlc_gotchas_rca"
    VALID_TIERS = ("global_dna", "stack_domain", "project_local")

    def __init__(self, host: str, port: int):
        self.client = chromadb.HttpClient(host=host, port=port)
        self.embedder = BilingualHashEmbedder()
        self.collection = self.client.get_or_create_collection(
            name=self.COLLECTION_NAME,
            metadata={"hnsw:space": "cosine"},
        )

    def heartbeat(self) -> int:
        return int(self.client.heartbeat())

    def upsert_gotcha(
        self,
        *,
        gotcha_id: str,
        title: str,
        content: str,
        category: str = "general",
        severity: str = "high",
        source_run: str = "seed",
        scope_domains: str = "global",
        reason: str = "",
        exception: str = "",
        active: bool = True,
        tier: str = "global_dna",
        project_id: str = "global",
        stack_tags: str = "",
        last_hit_at: str | None = None,
        false_positive_count: int = 0,
    ) -> None:
        norm_tier = tier if tier in self.VALID_TIERS else "global_dna"
        now_iso = last_hit_at or datetime.now(UTC).isoformat()
        doc = f"{gotcha_id} {title}: {content}"
        emb = self.embedder([doc])[0]
        self.collection.upsert(
            ids=[gotcha_id],
            embeddings=[emb],
            documents=[doc],
            metadatas=[
                {
                    "gotcha_id": gotcha_id,
                    "title": title,
                    "category": category,
                    "severity": severity,
                    "source_run": source_run,
                    "scope_domains": scope_domains,
                    "reason": reason,
                    "exception": exception,
                    "active": active,
                    "tier": norm_tier,
                    "project_id": project_id or "global",
                    "stack_tags": stack_tags or "",
                    "last_hit_at": now_iso,
                    "false_positive_count": int(false_positive_count),
                }
            ],
        )

    @staticmethod
    def _domain_matches(scope_domains: str, requested_domain: str | None) -> bool:
        if not requested_domain:
            return True
        tokens = [s.strip().lower() for s in (scope_domains or "global").split(",") if s.strip()]
        if not tokens or "global" in tokens:
            return True
        req = requested_domain.strip().lower()
        return req in tokens

    @staticmethod
    def _tier_allows_access(
        meta: dict[str, Any],
        *,
        project_id: str | None,
        stack_tags: list[str] | None,
    ) -> bool:
        """Enforce 3-Tier Federated Knowledge isolation (zero cross-project leakage)."""
        tier = str(meta.get("tier") or "global_dna").strip().lower()
        if tier == "global_dna":
            return True
        if tier == "project_local":
            # Strictly isolated: ONLY visible to the exact owning project_id
            owner = str(meta.get("project_id") or "").strip().lower()
            req_proj = (project_id or "").strip().lower()
            return bool(req_proj) and owner == req_proj
        if tier == "stack_domain":
            if not stack_tags:
                return True
            item_tags = {t.strip().lower() for t in str(meta.get("stack_tags") or "").split(",") if t.strip()}
            if not item_tags:
                return True
            req_tags = {t.strip().lower() for t in stack_tags if t.strip()}
            return bool(item_tags.intersection(req_tags))
        return True

    def query(
        self,
        query_text: str,
        top_k: int = 3,
        *,
        domain: str | None = None,
        min_similarity: float = 0.0,
        project_id: str | None = None,
        stack_tags: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        count = self.collection.count()
        if count == 0:
            return []
        emb = self.embedder([query_text])[0]
        # Fetch wider candidate pool when domain/tier/similarity filtering is active
        filtering = bool(domain or min_similarity > 0.0 or project_id or stack_tags)
        fetch_k = min(count, max(top_k * 5, 25)) if filtering else min(top_k, count)
        res = self.collection.query(
            query_embeddings=[emb],
            n_results=fetch_k,
            include=["documents", "metadatas", "distances"],
        )
        out: list[dict[str, Any]] = []
        for idx, gid in enumerate(res["ids"][0]):
            meta = res["metadatas"][0][idx] or {}
            if meta.get("active") is False:
                continue
            if not self._tier_allows_access(meta, project_id=project_id, stack_tags=stack_tags):
                continue
            sim = round(1.0 - float(res["distances"][0][idx]), 4)
            if sim < min_similarity:
                continue
            if not self._domain_matches(str(meta.get("scope_domains", "global")), domain):
                continue
            out.append(
                {
                    "gotcha_id": gid,
                    "document": res["documents"][0][idx],
                    "metadata": meta,
                    "similarity": sim,
                }
            )
            if len(out) >= top_k:
                break
        return out

    def anonymize_and_promote_gotcha(
        self,
        *,
        gotcha_id: str,
        target_tier: str,
        stack_tags: str = "",
        redact_terms: list[str] | None = None,
    ) -> dict[str, Any] | None:
        """ADLC 2.4: Anonymize project-specific terms and promote a Gotcha to stack_domain or global_dna."""
        if target_tier not in ("stack_domain", "global_dna"):
            raise ValueError("target_tier must be 'stack_domain' or 'global_dna'")
        existing = self.collection.get(ids=[gotcha_id], include=["documents", "metadatas"])
        ids = existing.get("ids") or []
        if not ids:
            return None
        doc = str((existing.get("documents") or [""])[0])
        meta = dict((existing.get("metadatas") or [{}])[0] or {})

        # Strip project_id and any caller-supplied business identifiers
        terms = [t.strip() for t in (redact_terms or []) if t and t.strip()]
        src_project = str(meta.get("project_id") or "").strip()
        if src_project and src_project != "global":
            terms.append(src_project)

        def _scrub(text: str) -> str:
            cleaned = text
            for term in terms:
                cleaned = re.sub(re.escape(term), "[PROJECT_REDACTED]", cleaned, flags=re.IGNORECASE)
            return cleaned

        raw_content = doc.split(": ", 1)[1] if ": " in doc else doc
        clean_title = _scrub(str(meta.get("title") or gotcha_id))
        clean_content = _scrub(raw_content)
        clean_reason = _scrub(str(meta.get("reason") or ""))

        self.upsert_gotcha(
            gotcha_id=gotcha_id,
            title=clean_title,
            content=clean_content,
            category=str(meta.get("category") or "general"),
            severity=str(meta.get("severity") or "high"),
            source_run="promoted_federated",
            scope_domains="global" if target_tier == "global_dna" else str(meta.get("scope_domains") or "global"),
            reason=clean_reason,
            exception=str(meta.get("exception") or ""),
            active=True,
            tier=target_tier,
            project_id="global",
            stack_tags=stack_tags or str(meta.get("stack_tags") or ""),
            false_positive_count=0,
        )
        return {
            "gotcha_id": gotcha_id,
            "promoted_to_tier": target_tier,
            "stack_tags": stack_tags or str(meta.get("stack_tags") or ""),
            "anonymized_terms_count": len(terms),
            "title": clean_title,
        }

    def run_knowledge_decay(
        self,
        *,
        stale_days: int = 90,
        max_false_positives: int = 2,
    ) -> dict[str, Any]:
        """ADLC 2.4: Archive stale or noisy Gotchas to keep prompts lean and preserve Prompt Cache."""
        data = self.collection.get(include=["documents", "metadatas"])
        ids = data.get("ids") or []
        docs = data.get("documents") or []
        metas = data.get("metadatas") or []
        cutoff = datetime.now(UTC) - timedelta(days=max(1, stale_days))
        archived: list[dict[str, Any]] = []

        for gid, doc, meta in zip(ids, docs, metas, strict=False):
            m = dict(meta or {})
            if m.get("active") is False:
                continue
            fp_count = int(m.get("false_positive_count") or 0)
            last_hit_raw = str(m.get("last_hit_at") or "").strip()
            is_stale = False
            if last_hit_raw:
                try:
                    dt = datetime.fromisoformat(last_hit_raw)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=UTC)
                    is_stale = dt < cutoff
                except ValueError:
                    is_stale = False

            reason_archive = ""
            if fp_count >= max_false_positives:
                reason_archive = f"false_positive_threshold({fp_count}>={max_false_positives})"
            elif is_stale:
                reason_archive = f"stale_over_{stale_days}_days"

            if reason_archive:
                m["active"] = False
                m["archived_reason"] = reason_archive
                emb = self.embedder([doc or gid])[0]
                self.collection.upsert(ids=[gid], embeddings=[emb], documents=[doc or gid], metadatas=[m])
                archived.append({"gotcha_id": gid, "reason": reason_archive})

        return {
            "scanned_count": len(ids),
            "archived_count": len(archived),
            "archived": archived,
        }

    def audit_gotchas(self) -> dict[str, Any]:
        """ADLC 2.1 R7 Hygiene Audit: flag unscoped, unreasoned, or overly absolute Gotchas."""
        data = self.collection.get(include=["documents", "metadatas"])
        ids = data.get("ids") or []
        docs = data.get("documents") or []
        metas = data.get("metadatas") or []
        findings: list[dict[str, Any]] = []

        for gid, doc, meta in zip(ids, docs, metas, strict=False):
            m = meta or {}
            issues: list[str] = []
            scope = str(m.get("scope_domains") or "").strip()
            reason = str(m.get("reason") or "").strip()
            if not scope:
                issues.append("missing_scope_domains")
            if not reason:
                issues.append("missing_reason")
            if _R7_ABSOLUTE_RULE_RE.search(doc or "") and (not scope or not reason):
                issues.append("unscoped_absolute_rule_R7")
            if issues:
                findings.append(
                    {
                        "gotcha_id": gid,
                        "title": m.get("title", ""),
                        "scope_domains": scope,
                        "issues": issues,
                    }
                )
        return {"total_gotchas": len(ids), "findings_count": len(findings), "findings": findings}

    def count(self) -> int:
        return int(self.collection.count())

    def seed_ats_baseline_gotchas(self) -> int:
        """Seed baseline Gotcha #04 (scoped to ats,pdf) & Gotcha #19 (global PII) with R7 metadata."""
        seeds = [
            (
                "GOTCHA-04",
                "PDF Exploit & Large Scan Upload OOM",
                "Xu ly file PDF CV tu ung vien nguoi dung la rat de bi dinh ma doc PDF Exploit, XSS hoac tran bo nho OOM khi upload file scan > 15MB 20MB. Bat buoc gio han kich thuoc upload toi da 15MB va co lap trong sandbox.",
                "security_parser",
                "critical",
                "ats,pdf,upload",
                "Prevent OOM and malicious PDF payloads in document upload pipelines",
                "Not applicable to apps without binary PDF/file upload",
            ),
            (
                "GOTCHA-19",
                "PII Candidate Data Compliance (Nghi dinh 13/2023/ND-CP)",
                "Du lieu ung vien ATS nhu SDT so dien thoai, Email, CCCD thuoc nhom du lieu dinh danh nhay cam PII. Can ma hoa khi luu tru, an danh che SDT 0912***678 tren giao dien Kanban va ghi audit log theo Nghi dinh 13/2023/ND-CP.",
                "pii_compliance",
                "critical",
                "global",
                "Legal compliance with Vietnamese Personal Data Protection Decree 13/2023/ND-CP",
                "Public non-PII catalog data only",
            ),
        ]
        for gid, title, content, category, severity, scope, reason, exc in seeds:
            self.upsert_gotcha(
                gotcha_id=gid,
                title=title,
                content=content,
                category=category,
                severity=severity,
                source_run="adlc_2_seed",
                scope_domains=scope,
                reason=reason,
                exception=exc,
                active=True,
            )
        return len(seeds)


class PostgresVectorGotchaStore:
    """ADLC 2.5 Single-Engine PostgreSQL 16 Hybrid Knowledge Store (Vector + tsvector FTS + Real RLS).

    Replaces ChromaDB with ACID PostgreSQL storage:
    - Exact-match + semantic Hybrid Search: `0.65 * cosine + 0.35 * normalized_ts_rank`
    - True PostgreSQL Row-Level Security via `SET LOCAL ROLE adlc_app` (NOBYPASSRLS) + `app.project_id`
    - Same public API as VectorGotchaStore for zero-downtime migration.
    """

    VALID_TIERS = ("global_dna", "stack_domain", "project_local")

    def __init__(self, db_uri: str, *, rls_role: str = "adlc_app"):
        self.db_uri = db_uri
        self.rls_role = rls_role
        self.embedder = BilingualHashEmbedder()

    def _connect(self):
        return psycopg2.connect(self.db_uri)

    def heartbeat(self) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            return int(cur.fetchone()[0])

    def _apply_rls_context(self, cur: Any, project_id: str | None) -> bool:
        """Switch transaction to non-owner NOBYPASSRLS role and bind app.project_id for real Postgres RLS."""
        if not project_id:
            return False
        cur.execute("SAVEPOINT adlc_rls_sp")
        try:
            cur.execute(pg_sql.SQL("SET LOCAL ROLE {}").format(pg_sql.Identifier(self.rls_role)))
            cur.execute("SELECT set_config('app.project_id', %s, true)", (project_id.strip().lower(),))
            cur.execute("RELEASE SAVEPOINT adlc_rls_sp")
            return True
        except psycopg2.Error:
            cur.execute("ROLLBACK TO SAVEPOINT adlc_rls_sp")
            cur.execute("SELECT set_config('app.project_id', %s, true)", (project_id.strip().lower(),))
            return False

    def upsert_gotcha(
        self,
        *,
        gotcha_id: str,
        title: str,
        content: str,
        category: str = "general",
        severity: str = "high",
        source_run: str = "seed",
        scope_domains: str = "global",
        reason: str = "",
        exception: str = "",
        active: bool = True,
        tier: str = "global_dna",
        project_id: str = "global",
        stack_tags: str = "",
        last_hit_at: str | None = None,
        false_positive_count: int = 0,
    ) -> None:
        norm_tier = tier if tier in self.VALID_TIERS else "global_dna"
        now_dt = datetime.fromisoformat(last_hit_at) if last_hit_at else datetime.now(UTC)
        doc = f"{gotcha_id} {title}: {content}"
        emb = self.embedder([doc])[0]
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO gotcha_knowledge (
                    gotcha_id, title, content, category, severity, source_run, scope_domains,
                    reason, exception, active, tier, project_id, stack_tags, embedding,
                    last_hit_at, false_positive_count, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (gotcha_id) DO UPDATE SET
                    title = EXCLUDED.title,
                    content = EXCLUDED.content,
                    category = EXCLUDED.category,
                    severity = EXCLUDED.severity,
                    source_run = EXCLUDED.source_run,
                    scope_domains = EXCLUDED.scope_domains,
                    reason = EXCLUDED.reason,
                    exception = EXCLUDED.exception,
                    active = EXCLUDED.active,
                    tier = EXCLUDED.tier,
                    project_id = EXCLUDED.project_id,
                    stack_tags = EXCLUDED.stack_tags,
                    embedding = EXCLUDED.embedding,
                    last_hit_at = EXCLUDED.last_hit_at,
                    false_positive_count = EXCLUDED.false_positive_count,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    gotcha_id,
                    title,
                    content,
                    category,
                    severity,
                    source_run,
                    scope_domains,
                    reason,
                    exception,
                    active,
                    norm_tier,
                    project_id or "global",
                    stack_tags or "",
                    emb,
                    now_dt,
                    int(false_positive_count),
                ),
            )

    def upsert_gotcha_with_outcome_acid(
        self,
        *,
        gotcha_id: str,
        title: str,
        content: str,
        project_id: str,
        run_id: str,
        outcome: str = "PREVENTED",
        tier: str = "project_local",
        reason: str = "",
        stack_tags: str = "",
    ) -> int:
        """ACID single-transaction write of both gotcha_knowledge and gotcha_effectiveness (zero Dual-Write Drift)."""
        norm_tier = tier if tier in self.VALID_TIERS else "project_local"
        doc = f"{gotcha_id} {title}: {content}"
        emb = self.embedder([doc])[0]
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO gotcha_knowledge (
                    gotcha_id, title, content, source_run, reason, tier, project_id, stack_tags, embedding
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (gotcha_id) DO UPDATE SET
                    title = EXCLUDED.title,
                    content = EXCLUDED.content,
                    reason = EXCLUDED.reason,
                    embedding = EXCLUDED.embedding,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (gotcha_id, title, content, run_id, reason, norm_tier, project_id, stack_tags, emb),
            )
            cur.execute(
                """
                INSERT INTO gotcha_effectiveness (gotcha_id, project_id, run_id, outcome, notes)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING event_id
                """,
                (gotcha_id, project_id, run_id, outcome.strip().upper(), reason),
            )
            return int(cur.fetchone()[0])

    def query(
        self,
        query_text: str,
        top_k: int = 3,
        *,
        domain: str | None = None,
        min_similarity: float = 0.0,
        project_id: str | None = None,
        stack_tags: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        q_emb = self.embedder([query_text])[0]
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            rls_enforced = self._apply_rls_context(cur, project_id)
            cur.execute(
                """
                SELECT
                    gotcha_id, title, content, category, severity, source_run, scope_domains,
                    reason, exception, active, tier, project_id, stack_tags, embedding,
                    last_hit_at, false_positive_count,
                    ts_rank_cd(search_tsv, plainto_tsquery('simple', %s)) AS fts_rank
                FROM gotcha_knowledge
                WHERE active = TRUE
                """,
                (query_text,),
            )
            rows = [dict(r) for r in cur.fetchall()]

        scored: list[dict[str, Any]] = []
        for r in rows:
            meta = {
                "gotcha_id": r["gotcha_id"],
                "title": r["title"],
                "category": r["category"],
                "severity": r["severity"],
                "source_run": r["source_run"],
                "scope_domains": r["scope_domains"],
                "reason": r["reason"],
                "exception": r["exception"],
                "active": bool(r["active"]),
                "tier": r["tier"],
                "project_id": r["project_id"],
                "stack_tags": r["stack_tags"],
                "last_hit_at": r["last_hit_at"].isoformat() if r.get("last_hit_at") else "",
                "false_positive_count": int(r.get("false_positive_count") or 0),
                "rls_enforced": rls_enforced,
            }
            if not VectorGotchaStore._tier_allows_access(meta, project_id=project_id, stack_tags=stack_tags):
                continue
            if not VectorGotchaStore._domain_matches(str(meta["scope_domains"]), domain):
                continue

            vec = r["embedding"] or []
            cosine = sum(float(a) * float(b) for a, b in zip(q_emb, vec, strict=False))
            fts_raw = float(r.get("fts_rank") or 0.0)
            fts_norm = min(1.0, fts_raw / (fts_raw + 0.5)) if fts_raw > 0 else 0.0
            hybrid_sim = round(max(0.0, min(1.0, 0.65 * cosine + 0.35 * fts_norm)), 4)
            if hybrid_sim < min_similarity:
                continue
            scored.append(
                {
                    "gotcha_id": r["gotcha_id"],
                    "document": f"{r['gotcha_id']} {r['title']}: {r['content']}",
                    "metadata": meta,
                    "similarity": hybrid_sim,
                    "cosine_similarity": round(cosine, 4),
                    "fts_score": round(fts_norm, 4),
                }
            )
        scored.sort(key=lambda item: (-item["similarity"], item["gotcha_id"]))
        return scored[:top_k]

    def anonymize_and_promote_gotcha(
        self,
        *,
        gotcha_id: str,
        target_tier: str,
        stack_tags: str = "",
        redact_terms: list[str] | None = None,
    ) -> dict[str, Any] | None:
        if target_tier not in ("stack_domain", "global_dna"):
            raise ValueError("target_tier must be 'stack_domain' or 'global_dna'")
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM gotcha_knowledge WHERE gotcha_id = %s", (gotcha_id,))
            row = cur.fetchone()
            if not row:
                return None
            r = dict(row)

        terms = [t.strip() for t in (redact_terms or []) if t and t.strip()]
        src_project = str(r.get("project_id") or "").strip()
        if src_project and src_project != "global":
            terms.append(src_project)

        def _scrub(text: str) -> str:
            cleaned = text
            for term in terms:
                cleaned = re.sub(re.escape(term), "[PROJECT_REDACTED]", cleaned, flags=re.IGNORECASE)
            return cleaned

        clean_title = _scrub(str(r["title"]))
        clean_content = _scrub(str(r["content"]))
        clean_reason = _scrub(str(r["reason"]))
        self.upsert_gotcha(
            gotcha_id=gotcha_id,
            title=clean_title,
            content=clean_content,
            category=str(r["category"]),
            severity=str(r["severity"]),
            source_run="promoted_federated",
            scope_domains="global" if target_tier == "global_dna" else str(r["scope_domains"]),
            reason=clean_reason,
            exception=str(r["exception"]),
            active=True,
            tier=target_tier,
            project_id="global",
            stack_tags=stack_tags or str(r["stack_tags"]),
            false_positive_count=0,
        )
        return {
            "gotcha_id": gotcha_id,
            "promoted_to_tier": target_tier,
            "stack_tags": stack_tags or str(r["stack_tags"]),
            "anonymized_terms_count": len(terms),
            "title": clean_title,
        }

    def run_knowledge_decay(
        self,
        *,
        stale_days: int = 90,
        max_false_positives: int = 2,
    ) -> dict[str, Any]:
        cutoff = datetime.now(UTC) - timedelta(days=max(1, stale_days))
        archived: list[dict[str, Any]] = []
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT gotcha_id, last_hit_at, false_positive_count, active FROM gotcha_knowledge")
            rows = [dict(r) for r in cur.fetchall()]
            for r in rows:
                if not r["active"]:
                    continue
                fp_count = int(r["false_positive_count"] or 0)
                dt = r.get("last_hit_at")
                is_stale = bool(dt and dt < cutoff)
                reason_archive = ""
                if fp_count >= max_false_positives:
                    reason_archive = f"false_positive_threshold({fp_count}>={max_false_positives})"
                elif is_stale:
                    reason_archive = f"stale_over_{stale_days}_days"
                if reason_archive:
                    cur.execute(
                        "UPDATE gotcha_knowledge SET active = FALSE, archived_reason = %s, updated_at = CURRENT_TIMESTAMP WHERE gotcha_id = %s",
                        (reason_archive, r["gotcha_id"]),
                    )
                    archived.append({"gotcha_id": r["gotcha_id"], "reason": reason_archive})
        return {"scanned_count": len(rows), "archived_count": len(archived), "archived": archived}

    def audit_gotchas(self) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT gotcha_id, title, content, scope_domains, reason FROM gotcha_knowledge")
            rows = [dict(r) for r in cur.fetchall()]
        findings: list[dict[str, Any]] = []
        for r in rows:
            issues: list[str] = []
            scope = str(r.get("scope_domains") or "").strip()
            reason = str(r.get("reason") or "").strip()
            if not scope:
                issues.append("missing_scope_domains")
            if not reason:
                issues.append("missing_reason")
            if _R7_ABSOLUTE_RULE_RE.search(str(r.get("content") or "")) and (not scope or not reason):
                issues.append("unscoped_absolute_rule_R7")
            if issues:
                findings.append(
                    {"gotcha_id": r["gotcha_id"], "title": r["title"], "scope_domains": scope, "issues": issues}
                )
        return {"total_gotchas": len(rows), "findings_count": len(findings), "findings": findings}

    def count(self) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM gotcha_knowledge")
            return int(cur.fetchone()[0])

    def seed_ats_baseline_gotchas(self) -> int:
        seeds = [
            (
                "GOTCHA-04",
                "PDF Exploit & Large Scan Upload OOM",
                "Xu ly file PDF CV tu ung vien nguoi dung la rat de bi dinh ma doc PDF Exploit, XSS hoac tran bo nho OOM khi upload file scan > 15MB 20MB. Bat buoc gio han kich thuoc upload toi da 15MB va co lap trong sandbox.",
                "security_parser",
                "critical",
                "ats,pdf,upload",
                "Prevent OOM and malicious PDF payloads in document upload pipelines",
                "Not applicable to apps without binary PDF/file upload",
            ),
            (
                "GOTCHA-19",
                "PII Candidate Data Compliance (Nghi dinh 13/2023/ND-CP)",
                "Du lieu ung vien ATS nhu SDT so dien thoai, Email, CCCD thuoc nhom du lieu dinh danh nhay cam PII. Can ma hoa khi luu tru, an danh che SDT 0912***678 tren giao dien Kanban va ghi audit log theo Nghi dinh 13/2023/ND-CP.",
                "pii_compliance",
                "critical",
                "global",
                "Legal compliance with Vietnamese Personal Data Protection Decree 13/2023/ND-CP",
                "Public non-PII catalog data only",
            ),
        ]
        for gid, title, content, category, severity, scope, reason, exc in seeds:
            self.upsert_gotcha(
                gotcha_id=gid,
                title=title,
                content=content,
                category=category,
                severity=severity,
                source_run="adlc_2_seed",
                scope_domains=scope,
                reason=reason,
                exception=exc,
                active=True,
                tier="global_dna",
                project_id="global",
            )
        return len(seeds)


class RelationalAuditGraphStore:
    """PostgreSQL store for Governance Audit, XAI Debates, PDCA Metrics, AST Blast Radius, Ceilings & OTel Traces."""

    def __init__(self, db_uri: str):
        self.db_uri = db_uri

    def _connect(self):
        return psycopg2.connect(self.db_uri)

    def ping(self) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            return cur.fetchone()[0] == 1

    def ensure_v21_schema(self) -> None:
        """Backward-compatible entry point ensuring ADLC 2.1 through 3.0 schemas exist."""
        self.ensure_v22_schema()

    def ensure_v22_schema(self) -> None:
        """Idempotently ensure ADLC 2.1-3.0 tables, Single-Engine RLS, Archaeology, Mutation & Rule Crystallizer."""
        ddl = [
            "ALTER TABLE debate_records ADD COLUMN IF NOT EXISTS assumptions_ledger JSONB DEFAULT '{}'::jsonb",
            "ALTER TABLE debate_records ADD COLUMN IF NOT EXISTS proposals_snapshot JSONB DEFAULT '[]'::jsonb",
            "ALTER TABLE debate_records ADD COLUMN IF NOT EXISTS needs_followup_round BOOLEAN DEFAULT FALSE",
            "ALTER TABLE debate_records ADD COLUMN IF NOT EXISTS move37_applicable BOOLEAN DEFAULT FALSE",
            "ALTER TABLE debate_records ADD COLUMN IF NOT EXISTS move37_present BOOLEAN DEFAULT FALSE",
            "ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS project_id VARCHAR(128) DEFAULT 'default'",
            "ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS invariants_json JSONB DEFAULT '[]'::jsonb",
            "ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS allowed_paths_json JSONB DEFAULT '[]'::jsonb",
            """
            CREATE TABLE IF NOT EXISTS ceiling_registry (
                ceiling_id SERIAL PRIMARY KEY,
                run_id VARCHAR(64),
                domain_key VARCHAR(128) NOT NULL DEFAULT 'general',
                title VARCHAR(255) NOT NULL,
                status VARCHAR(16) NOT NULL DEFAULT 'OPEN',
                diagnosis VARCHAR(32) NOT NULL DEFAULT 'model-ceiling',
                model_version VARCHAR(128) DEFAULT 'unknown',
                failing_check TEXT NOT NULL,
                observed_output TEXT DEFAULT '',
                next_try_hint TEXT DEFAULT '',
                solved_by_model VARCHAR(128),
                resolution_note TEXT,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                solved_at TIMESTAMP WITH TIME ZONE
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS human_approvals (
                approval_id VARCHAR(64) PRIMARY KEY,
                run_id VARCHAR(64) REFERENCES audit_runs(run_id) ON DELETE RESTRICT,
                debate_id INT REFERENCES debate_records(debate_id) ON DELETE RESTRICT,
                approval_type VARCHAR(32) NOT NULL DEFAULT 'tier3_decision',
                domain_key VARCHAR(128) NOT NULL DEFAULT 'general',
                status VARCHAR(16) NOT NULL DEFAULT 'PENDING',
                diff_sha256 VARCHAR(128) NOT NULL DEFAULT '',
                summary TEXT NOT NULL DEFAULT '',
                payload_json JSONB DEFAULT '{}'::jsonb,
                expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
                approver_id VARCHAR(128),
                decision_rationale TEXT,
                auto_gotcha_id VARCHAR(64),
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                resolved_at TIMESTAMP WITH TIME ZONE
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_human_approvals_status ON human_approvals(status, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_human_approvals_run ON human_approvals(run_id)",
            """
            CREATE TABLE IF NOT EXISTS gotcha_effectiveness (
                event_id SERIAL PRIMARY KEY,
                gotcha_id VARCHAR(64) NOT NULL,
                project_id VARCHAR(128) NOT NULL DEFAULT 'default',
                run_id VARCHAR(64),
                outcome VARCHAR(32) NOT NULL,
                notes TEXT DEFAULT '',
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_gotcha_eff_gid ON gotcha_effectiveness(gotcha_id, outcome)",
            "CREATE INDEX IF NOT EXISTS idx_gotcha_eff_project ON gotcha_effectiveness(project_id, created_at)",
            """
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
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_learning_snapshots_project ON learning_snapshots(project_id, created_at)",
            """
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
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_gotcha_knowledge_tsv ON gotcha_knowledge USING GIN (search_tsv)",
            "CREATE INDEX IF NOT EXISTS idx_gotcha_knowledge_tier_proj ON gotcha_knowledge (tier, project_id, active)",
            """
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'adlc_app') THEN
                    CREATE ROLE adlc_app NOLOGIN NOBYPASSRLS;
                END IF;
            END $$;
            """,
            "GRANT USAGE ON SCHEMA public TO adlc_app",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE gotcha_knowledge TO adlc_app",
            "ALTER TABLE gotcha_knowledge ENABLE ROW LEVEL SECURITY",
            "ALTER TABLE gotcha_knowledge FORCE ROW LEVEL SECURITY",
            "DROP POLICY IF EXISTS gotcha_knowledge_tenant_isolation ON gotcha_knowledge",
            """
            CREATE POLICY gotcha_knowledge_tenant_isolation ON gotcha_knowledge
                USING (
                    tier IN ('global_dna', 'stack_domain')
                    OR current_setting('app.project_id', true) IS NULL
                    OR current_setting('app.project_id', true) = ''
                    OR current_setting('app.project_id', true) = '__admin__'
                    OR lower(project_id) = lower(current_setting('app.project_id', true))
                )
                WITH CHECK (TRUE)
            """,
            """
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
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS implicit_coupling_edges (
                project_id VARCHAR(128) NOT NULL DEFAULT 'default',
                source_file VARCHAR(512) NOT NULL,
                target_file VARCHAR(512) NOT NULL,
                shared_fix_count INT NOT NULL,
                co_change_ratio NUMERIC(4,3) NOT NULL,
                last_co_changed VARCHAR(64) DEFAULT '',
                PRIMARY KEY (project_id, source_file, target_file)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS prod_error_bindings (
                binding_id SERIAL PRIMARY KEY,
                project_id VARCHAR(128) NOT NULL DEFAULT 'default',
                file_path VARCHAR(512) NOT NULL,
                error_signature VARCHAR(255) NOT NULL,
                occurrences_90d INT NOT NULL DEFAULT 1,
                last_seen_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                UNIQUE (project_id, file_path, error_signature)
            )
            """,
            """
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
            )
            """,
            """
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
            )
            """,
            """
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
            )
            """,
            """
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
            )
            """,
            """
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
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_crystallized_rules_active
                ON crystallized_rules (project_id, tier, status)
                WHERE status IN ('SHADOW', 'ACTIVE')
            """,
            """
            CREATE TABLE IF NOT EXISTS rule_execution_logs (
                exec_id SERIAL PRIMARY KEY,
                rule_id VARCHAR(64) NOT NULL REFERENCES crystallized_rules(rule_id) ON DELETE RESTRICT,
                run_id VARCHAR(64),
                verdict VARCHAR(32) NOT NULL CHECK (verdict IN ('HIT_BLOCKED', 'HIT_SHADOW', 'HIT_WAIVED_FP', 'CLEAN')),
                waive_reason TEXT DEFAULT '',
                exec_ms INT NOT NULL DEFAULT 0,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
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
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_discovery_artifacts_project
                ON discovery_artifacts (project_id, artifact_kind)
            """,
            """
            CREATE TABLE IF NOT EXISTS registered_runners (
                worker_id VARCHAR(128) PRIMARY KEY,
                runner_type VARCHAR(64) NOT NULL DEFAULT 'cliproxy_openai',
                capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
                status VARCHAR(32) NOT NULL DEFAULT 'ONLINE'
                    CHECK (status IN ('ONLINE', 'OFFLINE', 'DRAINING')),
                metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                last_heartbeat_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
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
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_work_orders_status_project
                ON work_orders (status, project_id, created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_work_orders_hitl
                ON work_orders (hitl_approval_id)
            """,
            """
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
            )
            """,
            """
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
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_skill_proposals_project_status
                ON skill_proposals (project_id, status)
            """,
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'debate_records_run_id_fkey' AND confdeltype = 'c') THEN
                    ALTER TABLE debate_records DROP CONSTRAINT debate_records_run_id_fkey;
                    ALTER TABLE debate_records ADD CONSTRAINT debate_records_run_id_fkey
                        FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE RESTRICT;
                END IF;
                IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'pdca_metrics_run_id_fkey' AND confdeltype = 'c') THEN
                    ALTER TABLE pdca_metrics DROP CONSTRAINT pdca_metrics_run_id_fkey;
                    ALTER TABLE pdca_metrics ADD CONSTRAINT pdca_metrics_run_id_fkey
                        FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE RESTRICT;
                END IF;
                IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'agent_traces_run_id_fkey' AND confdeltype = 'c') THEN
                    ALTER TABLE agent_traces DROP CONSTRAINT agent_traces_run_id_fkey;
                    ALTER TABLE agent_traces ADD CONSTRAINT agent_traces_run_id_fkey
                        FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE RESTRICT;
                END IF;
            END $$;
            """,
        ]
        with self._connect() as conn, conn.cursor() as cur:
            for stmt in ddl:
                cur.execute(stmt)

    # --- Runs & PDCA ---
    def create_run(
        self,
        *,
        run_id: str,
        goal_description: str,
        status: str = "RUNNING",
        route_mode: str = "full_dag",
        policy_version: str = "2.2.0",
    ) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_runs (run_id, goal_description, status, route_mode, policy_version)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (run_id) DO UPDATE
                SET status = EXCLUDED.status, route_mode = EXCLUDED.route_mode
                """,
                (run_id, goal_description, status, route_mode, policy_version),
            )

    def update_run_completion(
        self,
        *,
        run_id: str,
        status: str,
        total_tokens: int,
        estimated_cost_usd: float,
        cycle_time_sec: float,
    ) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE audit_runs
                SET status = %s, total_tokens = %s, estimated_cost_usd = %s, cycle_time_sec = %s
                WHERE run_id = %s
                """,
                (status, total_tokens, estimated_cost_usd, cycle_time_sec, run_id),
            )

    def record_debate(self, record: dict[str, Any]) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO debate_records (
                    run_id, topic, autonomy_tier, resolution_protocol,
                    proposal_secops, proposal_techlead, selected_option, rationale,
                    alternatives_rejected, assumptions_ledger, proposals_snapshot,
                    blast_radius, model_lineage, gotcha_refs,
                    policy_version, rollback_handle, arbitrator_score, confidence_margin,
                    rounds_used, needs_followup_round, move37_applicable, move37_present,
                    escalated_to_human
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s
                ) RETURNING debate_id
                """,
                (
                    record["run_id"],
                    record["topic"],
                    record["autonomy_tier"],
                    record["resolution_protocol"],
                    record["proposal_secops"],
                    record["proposal_techlead"],
                    record["selected_option"],
                    record["rationale"],
                    json.dumps(record.get("alternatives_rejected", []), ensure_ascii=False),
                    json.dumps(record.get("assumptions_ledger", {}), ensure_ascii=False),
                    json.dumps(record.get("proposals_snapshot", []), ensure_ascii=False),
                    json.dumps(record.get("blast_radius", {}), ensure_ascii=False),
                    json.dumps(record.get("model_lineage", {}), ensure_ascii=False),
                    json.dumps(record.get("gotcha_refs", []), ensure_ascii=False),
                    record.get("policy_version", "2.2.0"),
                    record.get("rollback_handle"),
                    record.get("arbitrator_score"),
                    record.get("confidence_margin"),
                    record.get("rounds_used", 1),
                    record.get("needs_followup_round", False),
                    record.get("move37_applicable", False),
                    record.get("move37_present", False),
                    record.get("escalated_to_human", False),
                ),
            )
            return int(cur.fetchone()[0])

    def get_debate_records(self, run_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM debate_records WHERE run_id = %s ORDER BY debate_id ASC", (run_id,))
            return [dict(r) for r in cur.fetchall()]

    def record_pdca_metric(
        self,
        *,
        run_id: str,
        sprint_name: str,
        error_rate: float,
        reduction_pct: float,
        automation_rate: float,
        decision_accuracy_pct: float,
        adaptation_time_sec: float,
        cost_per_accepted_change_usd: float,
    ) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO pdca_metrics (
                    run_id, sprint_name, error_rate, reduction_pct, automation_rate,
                    decision_accuracy_pct, adaptation_time_sec, cost_per_accepted_change_usd
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING metric_id
                """,
                (
                    run_id,
                    sprint_name,
                    error_rate,
                    reduction_pct,
                    automation_rate,
                    decision_accuracy_pct,
                    adaptation_time_sec,
                    cost_per_accepted_change_usd,
                ),
            )
            return int(cur.fetchone()[0])

    # --- ADLC 2.1 Ceiling Registry (IMPOSSIBLE.md) ---
    def record_ceiling(
        self,
        *,
        run_id: str | None,
        domain_key: str,
        title: str,
        diagnosis: str,
        model_version: str,
        failing_check: str,
        observed_output: str = "",
        next_try_hint: str = "",
    ) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ceiling_registry (
                    run_id, domain_key, title, status, diagnosis, model_version,
                    failing_check, observed_output, next_try_hint
                ) VALUES (%s, %s, %s, 'OPEN', %s, %s, %s, %s, %s)
                RETURNING ceiling_id
                """,
                (run_id, domain_key, title, diagnosis, model_version, failing_check, observed_output, next_try_hint),
            )
            return int(cur.fetchone()[0])

    def list_ceilings(
        self,
        *,
        run_id: str | None = None,
        status: str | None = None,
        domain_key: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT * FROM ceiling_registry
                WHERE (%s IS NULL OR run_id = %s)
                  AND (%s IS NULL OR status = %s)
                  AND (%s IS NULL OR domain_key = %s)
                ORDER BY ceiling_id DESC
                LIMIT 50
                """,
                (run_id, run_id, status, status, domain_key, domain_key),
            )
            return [dict(r) for r in cur.fetchall()]

    def mark_ceiling_solved(
        self,
        *,
        ceiling_id: int,
        solved_by_model: str,
        resolution_note: str = "",
    ) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                UPDATE ceiling_registry
                SET status = 'SOLVED', solved_by_model = %s, resolution_note = %s, solved_at = CURRENT_TIMESTAMP
                WHERE ceiling_id = %s
                RETURNING *
                """,
                (solved_by_model, resolution_note, ceiling_id),
            )
            row = cur.fetchone()
            return dict(row) if row else None

    # --- ADLC 2.2 Closed-Loop Human Approvals (Anti-TOCTOU + 24h TTL Fail-Closed) ---
    def create_human_approval(
        self,
        *,
        approval_id: str,
        run_id: str,
        debate_id: int | None = None,
        approval_type: str = "tier3_decision",
        domain_key: str = "general",
        diff_sha256: str = "",
        summary: str = "",
        payload: dict[str, Any] | None = None,
        ttl_hours: int = 24,
    ) -> dict[str, Any]:
        expires_at = datetime.now(UTC) + timedelta(hours=max(1, ttl_hours))
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO human_approvals (
                    approval_id, run_id, debate_id, approval_type, domain_key,
                    status, diff_sha256, summary, payload_json, expires_at
                ) VALUES (%s, %s, %s, %s, %s, 'PENDING', %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    approval_id,
                    run_id,
                    debate_id,
                    approval_type,
                    domain_key,
                    diff_sha256,
                    summary,
                    json.dumps(payload or {}, ensure_ascii=False),
                    expires_at,
                ),
            )
            return dict(cur.fetchone())

    def expire_overdue_approvals(self) -> int:
        """Fail-Closed sweep: transition any PENDING approvals past expires_at to EXPIRED."""
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE human_approvals
                SET status = 'EXPIRED', resolved_at = CURRENT_TIMESTAMP
                WHERE status = 'PENDING' AND expires_at < CURRENT_TIMESTAMP
                """
            )
            return int(cur.rowcount or 0)

    def get_human_approval(self, approval_id: str) -> dict[str, Any] | None:
        self.expire_overdue_approvals()
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM human_approvals WHERE approval_id = %s", (approval_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def list_human_approvals(
        self,
        *,
        status: str | None = "PENDING",
        run_id: str | None = None,
    ) -> list[dict[str, Any]]:
        self.expire_overdue_approvals()
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT * FROM human_approvals
                WHERE (%s IS NULL OR status = %s)
                  AND (%s IS NULL OR run_id = %s)
                ORDER BY created_at DESC
                LIMIT 50
                """,
                (status, status, run_id, run_id),
            )
            return [dict(r) for r in cur.fetchall()]

    def resolve_human_approval(
        self,
        *,
        approval_id: str,
        decision: str,  # APPROVED | REJECTED
        approver_id: str,
        rationale: str,
        expected_diff_sha256: str | None = None,
        auto_gotcha_id: str | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        """Resolve a PENDING approval with strict anti-TOCTOU diff_sha256 check and Fail-Closed TTL."""
        self.expire_overdue_approvals()
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM human_approvals WHERE approval_id = %s", (approval_id,))
            row = cur.fetchone()
            if not row:
                return "NOT_FOUND", None
            rec = dict(row)
            if rec["status"] == "EXPIRED":
                return "EXPIRED", rec
            if rec["status"] != "PENDING":
                return "ALREADY_RESOLVED", rec
            stored_sha = str(rec.get("diff_sha256") or "")
            if stored_sha and expected_diff_sha256 is not None and stored_sha != expected_diff_sha256:
                return "DIFF_MISMATCH", rec
            if stored_sha and expected_diff_sha256 is None:
                return "DIFF_REQUIRED", rec

            cur.execute(
                """
                UPDATE human_approvals
                SET status = %s,
                    approver_id = %s,
                    decision_rationale = %s,
                    auto_gotcha_id = %s,
                    resolved_at = CURRENT_TIMESTAMP
                WHERE approval_id = %s AND status = 'PENDING'
                RETURNING *
                """,
                (decision, approver_id, rationale, auto_gotcha_id, approval_id),
            )
            updated = cur.fetchone()
            if not updated:
                return "ALREADY_RESOLVED", rec
            return "OK", dict(updated)

    # --- OTel-Compatible Traces & PII Audit ---
    def record_trace(
        self,
        *,
        trace_id: str,
        span_id: str,
        run_id: str,
        agent_role: str,
        action_name: str,
        status: str,
        model_id: str | None = None,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
        latency_ms: float = 0.0,
        attributes: dict[str, Any] | None = None,
    ) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO agent_traces (
                    trace_id, span_id, run_id, agent_role, model_id,
                    action_name, status, tokens_in, tokens_out, cost_usd, latency_ms, attributes
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (span_id) DO NOTHING
                """,
                (
                    trace_id,
                    span_id,
                    run_id,
                    agent_role,
                    model_id,
                    action_name,
                    status,
                    tokens_in,
                    tokens_out,
                    cost_usd,
                    latency_ms,
                    json.dumps(attributes or {}, ensure_ascii=False),
                ),
            )

    def record_pii_audit(
        self,
        *,
        run_id: str | None,
        actor: str,
        action: str,
        pii_types_detected: list[str],
        redacted: bool = True,
        reason: str = "",
    ) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO pii_access_audit (run_id, actor, action, pii_types_detected, redacted, reason)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING audit_id
                """,
                (run_id, actor, action, json.dumps(pii_types_detected), redacted, reason),
            )
            return int(cur.fetchone()[0])

    # --- AST Relational Code Graph & Recursive Blast Radius (Python + JS/TS) ---
    def index_python_sources(self, repo_name: str, files: dict[str, str]) -> dict[str, Any]:
        """Parse Python (stdlib AST) and JS/TS (lightweight symbol/call extractor) into code_nodes + code_edges."""
        nodes: list[tuple[str, str, str, str, str]] = []
        edges: list[tuple[str, str, str]] = []
        symbol_to_node: dict[str, str] = {}
        skipped_files: list[dict[str, str]] = []

        parsed_py: dict[str, ast.AST] = {}
        parsed_js: dict[str, str] = {}
        js_exts = (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")
        js_fn_re = re.compile(
            r"(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(|"
            r"(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>"
        )
        js_cls_re = re.compile(r"(?:export\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b")
        js_call_re = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
        js_keywords = frozenset({"if", "for", "while", "switch", "catch", "function", "return", "new", "typeof", "await"})

        for file_path, code in files.items():
            lower_path = file_path.lower()
            if lower_path.endswith(js_exts):
                mod_name = re.sub(r"\.(?:m?js|cjs|tsx?|jsx)$", "", file_path).replace("/", ".")
                mod_id = f"{repo_name}:{mod_name}"
                nodes.append((mod_id, repo_name, file_path, mod_name, "module"))
                symbol_to_node[mod_name] = mod_id
                parsed_js[file_path] = code

                for m in js_fn_re.finditer(code):
                    fn_name = m.group(1) or m.group(2)
                    if fn_name:
                        fn_id = f"{repo_name}:{file_path}:{fn_name}"
                        nodes.append((fn_id, repo_name, file_path, fn_name, "function"))
                        edges.append((mod_id, fn_id, "defines"))
                        symbol_to_node[fn_name] = fn_id
                for m in js_cls_re.finditer(code):
                    cls_name = m.group(1)
                    cls_id = f"{repo_name}:{file_path}:{cls_name}"
                    nodes.append((cls_id, repo_name, file_path, cls_name, "class"))
                    edges.append((mod_id, cls_id, "defines"))
                    symbol_to_node[cls_name] = cls_id
                continue

            if not lower_path.endswith(".py"):
                skipped_files.append({"file_path": file_path, "reason": "unsupported_extension"})
                continue

            try:
                tree = ast.parse(code, filename=file_path)
            except SyntaxError as exc:
                skipped_files.append({"file_path": file_path, "reason": f"syntax_error: {exc.msg}"})
                continue

            parsed_py[file_path] = tree
            mod_name = file_path.removesuffix(".py").replace("/", ".")
            mod_id = f"{repo_name}:{mod_name}"
            nodes.append((mod_id, repo_name, file_path, mod_name, "module"))
            symbol_to_node[mod_name] = mod_id

            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_id = f"{repo_name}:{file_path}:{node.name}"
                    nodes.append((fn_id, repo_name, file_path, node.name, "function"))
                    edges.append((mod_id, fn_id, "defines"))
                    symbol_to_node[node.name] = fn_id
                elif isinstance(node, ast.ClassDef):
                    cls_id = f"{repo_name}:{file_path}:{node.name}"
                    nodes.append((cls_id, repo_name, file_path, node.name, "class"))
                    edges.append((mod_id, cls_id, "defines"))
                    symbol_to_node[node.name] = cls_id

        for file_path, tree in parsed_py.items():
            mod_name = file_path.removesuffix(".py").replace("/", ".")
            mod_id = f"{repo_name}:{mod_name}"

            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    if node.module in symbol_to_node:
                        edges.append((mod_id, symbol_to_node[node.module], "imports"))
                    for alias in node.names:
                        if alias.name in symbol_to_node:
                            edges.append((mod_id, symbol_to_node[alias.name], "imports"))
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    caller_id = f"{repo_name}:{file_path}:{node.name}"
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            callee_name = None
                            if isinstance(sub.func, ast.Name):
                                callee_name = sub.func.id
                            elif isinstance(sub.func, ast.Attribute):
                                callee_name = sub.func.attr
                            if callee_name and callee_name in symbol_to_node:
                                target_id = symbol_to_node[callee_name]
                                if target_id != caller_id:
                                    edges.append((caller_id, target_id, "calls"))

        for file_path, code in parsed_js.items():
            mod_name = re.sub(r"\.(?:m?js|cjs|tsx?|jsx)$", "", file_path).replace("/", ".")
            mod_id = f"{repo_name}:{mod_name}"
            for m in js_call_re.finditer(code):
                callee = m.group(1)
                if callee not in js_keywords and callee in symbol_to_node:
                    target_id = symbol_to_node[callee]
                    if target_id != mod_id:
                        edges.append((mod_id, target_id, "calls"))

        with self._connect() as conn, conn.cursor() as cur:
            for n in nodes:
                cur.execute(
                    """
                    INSERT INTO code_nodes (node_id, repo_name, file_path, symbol_name, node_type)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (node_id) DO UPDATE
                    SET file_path = EXCLUDED.file_path, symbol_name = EXCLUDED.symbol_name, updated_at = CURRENT_TIMESTAMP
                    """,
                    n,
                )
            for src, dst, etype in set(edges):
                cur.execute(
                    """
                    INSERT INTO code_edges (source_node_id, target_node_id, edge_type)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (source_node_id, target_node_id, edge_type) DO NOTHING
                    """,
                    (src, dst, etype),
                )

        return {
            "nodes_indexed": len(nodes),
            "edges_indexed": len(set(edges)),
            "skipped_files": skipped_files,
        }

    def query_blast_radius(self, repo_name: str, target_symbol: str) -> dict[str, Any]:
        """Use Recursive CTE to find all upstream modules/functions impacted by modifying target_symbol."""
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                WITH RECURSIVE impacted AS (
                    SELECT node_id, file_path, symbol_name, node_type, 0 AS depth
                    FROM code_nodes
                    WHERE repo_name = %s AND symbol_name = %s
                    UNION
                    SELECT cn.node_id, cn.file_path, cn.symbol_name, cn.node_type, imp.depth + 1
                    FROM code_edges ce
                    JOIN impacted imp ON ce.target_node_id = imp.node_id
                    JOIN code_nodes cn ON ce.source_node_id = cn.node_id
                    WHERE imp.depth < 6
                )
                SELECT DISTINCT node_id, file_path, symbol_name, node_type, MIN(depth) AS depth
                FROM impacted
                GROUP BY node_id, file_path, symbol_name, node_type
                ORDER BY depth ASC, file_path ASC
                """,
                (repo_name, target_symbol),
            )
            rows = [dict(r) for r in cur.fetchall()]
            affected_files = sorted({r["file_path"] for r in rows})
            return {
                "repo_name": repo_name,
                "target_symbol": target_symbol,
                "impacted_count": len(rows),
                "affected_files": affected_files,
                "impacted_nodes": rows,
            }

    # --- Earned & Expiring Autonomy (SANS 2026) ---
    def get_autonomy_grant(self, domain_key: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM autonomy_grants WHERE domain_key = %s", (domain_key,))
            row = cur.fetchone()
            if not row:
                return None
            grant = dict(row)
            expires_at = grant.get("expires_at")
            grant["is_expired"] = bool(expires_at and expires_at < datetime.now(UTC))
            return grant

    def upsert_autonomy_outcome(
        self,
        *,
        domain_key: str,
        model_version: str,
        human_override: bool,
        max_override_rate: float = 0.05,
        min_sample_size: int = 5,
        ttl_days: int = 30,
        demote_on_model_change: bool = True,
    ) -> dict[str, Any]:
        now = datetime.now(UTC)
        existing = self.get_autonomy_grant(domain_key)
        if not existing:
            decisions = 1
            overrides = 1 if human_override else 0
            tier = "tier_2"
            demoted_reason = None
            expires_at = now + timedelta(days=ttl_days)
        else:
            decisions = int(existing["recent_decisions"]) + 1
            overrides = int(existing["recent_overrides"]) + (1 if human_override else 0)
            tier = existing["current_tier"]
            demoted_reason = existing["demoted_reason"]
            expires_at = existing["expires_at"]

            if demote_on_model_change and existing["model_version"] != model_version:
                tier = "tier_3"
                demoted_reason = f"model_changed: {existing['model_version']} -> {model_version}"
            elif expires_at < now:
                tier = "tier_3"
                demoted_reason = "grant_expired"
            elif decisions >= min_sample_size and (overrides / decisions) > max_override_rate:
                tier = "tier_3"
                demoted_reason = (
                    f"override_rate_exceeded: {overrides}/{decisions} ({overrides / decisions:.1%}) > {max_override_rate:.1%}"
                )

        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO autonomy_grants (
                    domain_key, current_tier, model_version, recent_decisions,
                    recent_overrides, expires_at, demoted_reason, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (domain_key) DO UPDATE SET
                    current_tier = EXCLUDED.current_tier,
                    model_version = EXCLUDED.model_version,
                    recent_decisions = EXCLUDED.recent_decisions,
                    recent_overrides = EXCLUDED.recent_overrides,
                    expires_at = EXCLUDED.expires_at,
                    demoted_reason = EXCLUDED.demoted_reason,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (domain_key, tier, model_version, decisions, overrides, expires_at, demoted_reason),
            )
        return {
            "domain_key": domain_key,
            "current_tier": tier,
            "model_version": model_version,
            "recent_decisions": decisions,
            "recent_overrides": overrides,
            "demoted_reason": demoted_reason,
        }

    def promote_autonomy_grant(
        self,
        *,
        domain_key: str,
        model_version: str,
        evidence: str,
        ttl_days: int = 30,
    ) -> dict[str, Any]:
        """Restore a demoted/expired domain grant back to tier_2 with verified evidence & fresh TTL."""
        expires_at = datetime.now(UTC) + timedelta(days=ttl_days)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO autonomy_grants (
                    domain_key, current_tier, model_version, recent_decisions,
                    recent_overrides, expires_at, demoted_reason, updated_at
                ) VALUES (%s, 'tier_2', %s, 0, 0, %s, NULL, CURRENT_TIMESTAMP)
                ON CONFLICT (domain_key) DO UPDATE SET
                    current_tier = 'tier_2',
                    model_version = EXCLUDED.model_version,
                    recent_decisions = 0,
                    recent_overrides = 0,
                    expires_at = EXCLUDED.expires_at,
                    demoted_reason = NULL,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (domain_key, model_version, expires_at),
            )
        return {
            "domain_key": domain_key,
            "current_tier": "tier_2",
            "model_version": model_version,
            "evidence": evidence,
            "expires_at": expires_at.isoformat(),
        }

    def get_overview_tables(self) -> dict[str, Any]:
        def _serialize(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
            out = []
            for r in rows:
                item = {}
                for k, v in r.items():
                    if hasattr(v, "isoformat"):
                        item[k] = v.isoformat()
                    elif isinstance(v, (int, float, str, bool, list, dict)) or v is None:
                        item[k] = v
                    else:
                        item[k] = float(v)
                out.append(item)
            return out

        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM debate_records ORDER BY debate_id DESC LIMIT 10")
            debates = _serialize([dict(r) for r in cur.fetchall()])
            cur.execute("SELECT * FROM agent_traces ORDER BY created_at DESC LIMIT 15")
            traces = _serialize([dict(r) for r in cur.fetchall()])
            cur.execute("SELECT * FROM pdca_metrics ORDER BY metric_id DESC LIMIT 10")
            pdca = _serialize([dict(r) for r in cur.fetchall()])
            cur.execute("SELECT * FROM pii_access_audit ORDER BY audit_id DESC LIMIT 10")
            pii = _serialize([dict(r) for r in cur.fetchall()])
            cur.execute("SELECT * FROM ceiling_registry ORDER BY ceiling_id DESC LIMIT 10")
            ceilings = _serialize([dict(r) for r in cur.fetchall()])
            cur.execute("SELECT * FROM human_approvals ORDER BY created_at DESC LIMIT 10")
            approvals = _serialize([dict(r) for r in cur.fetchall()])
        return {
            "debate_records": debates,
            "agent_traces": traces,
            "pdca_metrics": pdca,
            "pii_access_audit": pii,
            "ceiling_registry": ceilings,
            "human_approvals": approvals,
        }

    def get_prometheus_metrics(self) -> str:
        self.expire_overdue_approvals()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(estimated_cost_usd), 0) FROM audit_runs"
            )
            runs_cnt, total_tokens, total_cost = cur.fetchone()
            cur.execute("SELECT COUNT(*), COUNT(*) FILTER (WHERE escalated_to_human) FROM debate_records")
            debates_cnt, escalations_cnt = cur.fetchone()
            cur.execute("SELECT COUNT(*) FROM pii_access_audit")
            pii_events = cur.fetchone()[0]
            cur.execute("SELECT COUNT(*) FROM code_nodes")
            ast_nodes = cur.fetchone()[0]
            cur.execute(
                "SELECT COUNT(*) FILTER (WHERE status = 'OPEN'), COUNT(*) FILTER (WHERE status = 'SOLVED') FROM ceiling_registry"
            )
            ceilings_open, ceilings_solved = cur.fetchone()
            cur.execute(
                "SELECT COUNT(*) FILTER (WHERE status = 'PENDING'), COUNT(*) FILTER (WHERE status = 'EXPIRED') FROM human_approvals"
            )
            approvals_pending, approvals_expired = cur.fetchone()
        return "\n".join(
            [
                "# HELP adlc_runs_total Total ADLC runs recorded",
                "# TYPE adlc_runs_total counter",
                f"adlc_runs_total {runs_cnt}",
                "# HELP adlc_tokens_total Total tokens consumed across runs",
                "# TYPE adlc_tokens_total counter",
                f"adlc_tokens_total {total_tokens}",
                "# HELP adlc_cost_usd_total Total estimated USD cost across runs",
                "# TYPE adlc_cost_usd_total counter",
                f"adlc_cost_usd_total {float(total_cost):.6f}",
                "# HELP adlc_debates_total Total team decisions recorded",
                "# TYPE adlc_debates_total counter",
                f"adlc_debates_total {debates_cnt}",
                "# HELP adlc_hitl_escalations_total Total decisions escalated to Tier 3 HITL",
                "# TYPE adlc_hitl_escalations_total counter",
                f"adlc_hitl_escalations_total {escalations_cnt}",
                "# HELP adlc_hitl_approvals_pending Pending Tier 3 HITL approval tickets",
                "# TYPE adlc_hitl_approvals_pending gauge",
                f"adlc_hitl_approvals_pending {approvals_pending}",
                "# HELP adlc_hitl_approvals_expired Fail-closed expired HITL approval tickets",
                "# TYPE adlc_hitl_approvals_expired counter",
                f"adlc_hitl_approvals_expired {approvals_expired}",
                "# HELP adlc_pii_redactions_total Total PII redaction audit events",
                "# TYPE adlc_pii_redactions_total counter",
                f"adlc_pii_redactions_total {pii_events}",
                "# HELP adlc_ast_nodes_total Total indexed AST code graph nodes",
                "# TYPE adlc_ast_nodes_total counter",
                f"adlc_ast_nodes_total {ast_nodes}",
                "# HELP adlc_ceilings_open_total Open empirical ceiling entries (IMPOSSIBLE.md)",
                "# TYPE adlc_ceilings_open_total gauge",
                f"adlc_ceilings_open_total {ceilings_open}",
                "# HELP adlc_ceilings_solved_total Solved empirical ceiling entries",
                "# TYPE adlc_ceilings_solved_total counter",
                f"adlc_ceilings_solved_total {ceilings_solved}",
                "",
            ]
        )

    # --- ADLC 2.4 Self-Improvement Observability & Shadow A/B Audit ---
    def record_gotcha_outcome(
        self,
        *,
        gotcha_id: str,
        project_id: str = "default",
        run_id: str | None = None,
        outcome: str = "PREVENTED",
        notes: str = "",
    ) -> int:
        norm = outcome.strip().upper()
        if norm not in ("PREVENTED", "REPEATED", "FALSE_POSITIVE"):
            raise ValueError("outcome must be PREVENTED, REPEATED, or FALSE_POSITIVE")
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO gotcha_effectiveness (gotcha_id, project_id, run_id, outcome, notes)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING event_id
                """,
                (gotcha_id, project_id or "default", run_id, norm, notes),
            )
            return int(cur.fetchone()[0])

    def record_learning_snapshot(
        self,
        *,
        project_id: str = "default",
        sprint_name: str,
        first_pass_gate_rate: float,
        repeat_defect_rate: float,
        mean_sandbox_retries: float,
        goldfish_early_catch_rate: float = 0.0,
        cpac_usd: float = 0.0,
        hitl_reject_rate: float = 0.0,
        is_shadow_baseline: bool = False,
    ) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO learning_snapshots (
                    project_id, sprint_name, first_pass_gate_rate, repeat_defect_rate,
                    mean_sandbox_retries, goldfish_early_catch_rate, cpac_usd,
                    hitl_reject_rate, is_shadow_baseline
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING snapshot_id
                """,
                (
                    project_id or "default",
                    sprint_name,
                    first_pass_gate_rate,
                    repeat_defect_rate,
                    mean_sandbox_retries,
                    goldfish_early_catch_rate,
                    cpac_usd,
                    hitl_reject_rate,
                    is_shadow_baseline,
                ),
            )
            return int(cur.fetchone()[0])

    def get_improvement_metrics(self, *, project_id: str | None = None) -> dict[str, Any]:
        """Compute quantitative ADLC 2.4 self-improvement curves, promotion/decay candidates & Shadow A/B delta."""
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if project_id:
                cur.execute(
                    "SELECT * FROM gotcha_effectiveness WHERE project_id = %s ORDER BY event_id ASC",
                    (project_id,),
                )
            else:
                cur.execute("SELECT * FROM gotcha_effectiveness ORDER BY event_id ASC")
            eff_rows = [dict(r) for r in cur.fetchall()]

            if project_id:
                cur.execute(
                    "SELECT * FROM learning_snapshots WHERE project_id = %s ORDER BY snapshot_id ASC",
                    (project_id,),
                )
            else:
                cur.execute("SELECT * FROM learning_snapshots ORDER BY snapshot_id ASC")
            snap_rows = [dict(r) for r in cur.fetchall()]

        prevented = sum(1 for r in eff_rows if r["outcome"] == "PREVENTED")
        repeated = sum(1 for r in eff_rows if r["outcome"] == "REPEATED")
        false_positives = sum(1 for r in eff_rows if r["outcome"] == "FALSE_POSITIVE")
        denom = prevented + repeated
        repeat_defect_rate_pct = round((repeated / denom) * 100.0, 2) if denom > 0 else 0.0
        prevention_rate_pct = round((prevented / denom) * 100.0, 2) if denom > 0 else 0.0

        # Promotion candidates: gotchas with PREVENTED across >= 2 distinct projects
        projects_per_gotcha: dict[str, set[str]] = {}
        fp_per_gotcha: dict[str, int] = {}
        for r in eff_rows:
            gid = str(r["gotcha_id"])
            if r["outcome"] == "PREVENTED":
                projects_per_gotcha.setdefault(gid, set()).add(str(r["project_id"]))
            elif r["outcome"] == "FALSE_POSITIVE":
                fp_per_gotcha[gid] = fp_per_gotcha.get(gid, 0) + 1

        promotion_candidates = sorted(gid for gid, projs in projects_per_gotcha.items() if len(projs) >= 2)
        decay_candidates = sorted(gid for gid, cnt in fp_per_gotcha.items() if cnt >= 2)

        def _fmt_snap(s: dict[str, Any]) -> dict[str, Any]:
            return {
                "snapshot_id": int(s["snapshot_id"]),
                "project_id": s["project_id"],
                "sprint_name": s["sprint_name"],
                "first_pass_gate_rate": float(s["first_pass_gate_rate"]),
                "repeat_defect_rate": float(s["repeat_defect_rate"]),
                "mean_sandbox_retries": float(s["mean_sandbox_retries"]),
                "goldfish_early_catch_rate": float(s["goldfish_early_catch_rate"]),
                "cpac_usd": float(s["cpac_usd"]),
                "hitl_reject_rate": float(s["hitl_reject_rate"]),
                "is_shadow_baseline": bool(s["is_shadow_baseline"]),
            }

        learned_snaps = [_fmt_snap(s) for s in snap_rows if not s.get("is_shadow_baseline")]
        baseline_snaps = [_fmt_snap(s) for s in snap_rows if s.get("is_shadow_baseline")]

        fpgr_delta = 0.0
        rdr_delta = 0.0
        cpac_delta = 0.0
        is_improving = False
        if len(learned_snaps) >= 2:
            first, last = learned_snaps[0], learned_snaps[-1]
            fpgr_delta = round(last["first_pass_gate_rate"] - first["first_pass_gate_rate"], 2)
            rdr_delta = round(last["repeat_defect_rate"] - first["repeat_defect_rate"], 2)
            cpac_delta = round(last["cpac_usd"] - first["cpac_usd"], 6)
            is_improving = fpgr_delta > 0 and rdr_delta <= 0

        shadow_ab_audit: dict[str, Any] = {"available": False}
        if baseline_snaps and learned_snaps:
            b_last = baseline_snaps[-1]
            l_last = learned_snaps[-1]
            shadow_ab_audit = {
                "available": True,
                "baseline_sprint": b_last["sprint_name"],
                "learned_sprint": l_last["sprint_name"],
                "delta_fpgr_pct": round(l_last["first_pass_gate_rate"] - b_last["first_pass_gate_rate"], 2),
                "delta_rdr_pct": round(l_last["repeat_defect_rate"] - b_last["repeat_defect_rate"], 2),
                "delta_cpac_usd": round(l_last["cpac_usd"] - b_last["cpac_usd"], 6),
                "causal_improvement_confirmed": (
                    l_last["first_pass_gate_rate"] > b_last["first_pass_gate_rate"]
                    and l_last["repeat_defect_rate"] <= b_last["repeat_defect_rate"]
                ),
            }

        return {
            "project_id": project_id or "all",
            "gotcha_stats": {
                "total_events": len(eff_rows),
                "prevented": prevented,
                "repeated": repeated,
                "false_positives": false_positives,
                "prevention_rate_pct": prevention_rate_pct,
                "repeat_defect_rate_pct": repeat_defect_rate_pct,
                "promotion_candidates": promotion_candidates,
                "decay_candidates": decay_candidates,
            },
            "trend": {
                "snapshots_count": len(learned_snaps),
                "snapshots": learned_snaps,
                "fpgr_delta_pct": fpgr_delta,
                "rdr_delta_pct": rdr_delta,
                "cpac_delta_usd": cpac_delta,
                "is_improving": is_improving,
            },
            "shadow_ab_audit": shadow_ab_audit,
        }

    # --- ADLC 2.5: Externalized Harness State (Anti Context-Rot) ---
    def set_run_harness_state(
        self,
        *,
        run_id: str,
        project_id: str = "default",
        invariants: list[str] | None = None,
        allowed_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE audit_runs
                SET project_id = %s, invariants_json = %s, allowed_paths_json = %s
                WHERE run_id = %s
                """,
                (
                    project_id or "default",
                    json.dumps(invariants or [], ensure_ascii=False),
                    json.dumps(allowed_paths or [], ensure_ascii=False),
                    run_id,
                ),
            )
        return {
            "run_id": run_id,
            "project_id": project_id or "default",
            "invariants": invariants or [],
            "allowed_paths": allowed_paths or [],
        }

    def get_run_harness_state(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT run_id, project_id, goal_description, status, invariants_json, allowed_paths_json FROM audit_runs WHERE run_id = %s",
                (run_id,),
            )
            row = cur.fetchone()
            if not row:
                return None
            r = dict(row)
            return {
                "run_id": r["run_id"],
                "project_id": r.get("project_id") or "default",
                "goal_description": r["goal_description"],
                "status": r["status"],
                "invariants": r.get("invariants_json") or [],
                "allowed_paths": r.get("allowed_paths_json") or [],
            }

    # --- ADLC 2.6: Reverse-Spec Archaeology Persistence ---
    def save_archaeology_scan(
        self,
        *,
        project_id: str,
        signals: list[dict[str, Any]],
        implicit_edges: list[dict[str, Any]],
    ) -> dict[str, int]:
        with self._connect() as conn, conn.cursor() as cur:
            for s in signals:
                cur.execute(
                    """
                    INSERT INTO code_archaeology_signals (
                        project_id, file_path, churn_count, revert_count, fix_count, fragility_level, historical_notes, updated_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                    ON CONFLICT (project_id, file_path) DO UPDATE SET
                        churn_count = EXCLUDED.churn_count,
                        revert_count = EXCLUDED.revert_count,
                        fix_count = EXCLUDED.fix_count,
                        fragility_level = EXCLUDED.fragility_level,
                        historical_notes = EXCLUDED.historical_notes,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (
                        project_id,
                        s["file_path"],
                        int(s["churn_count"]),
                        int(s["revert_count"]),
                        int(s.get("fix_count", 0)),
                        s["fragility_level"],
                        json.dumps(s.get("historical_notes", []), ensure_ascii=False),
                    ),
                )
            for e in implicit_edges:
                cur.execute(
                    """
                    INSERT INTO implicit_coupling_edges (
                        project_id, source_file, target_file, shared_fix_count, co_change_ratio, last_co_changed
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (project_id, source_file, target_file) DO UPDATE SET
                        shared_fix_count = EXCLUDED.shared_fix_count,
                        co_change_ratio = EXCLUDED.co_change_ratio,
                        last_co_changed = EXCLUDED.last_co_changed
                    """,
                    (
                        project_id,
                        e["source_file"],
                        e["target_file"],
                        int(e["shared_fix_count"]),
                        float(e["co_change_ratio"]),
                        str(e.get("last_co_changed", "")),
                    ),
                )
        return {"signals_saved": len(signals), "implicit_edges_saved": len(implicit_edges)}

    def record_prod_error_binding(
        self,
        *,
        project_id: str,
        file_path: str,
        error_signature: str,
        occurrences_90d: int = 1,
    ) -> int:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO prod_error_bindings (project_id, file_path, error_signature, occurrences_90d, last_seen_at)
                VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (project_id, file_path, error_signature) DO UPDATE SET
                    occurrences_90d = prod_error_bindings.occurrences_90d + EXCLUDED.occurrences_90d,
                    last_seen_at = CURRENT_TIMESTAMP
                RETURNING binding_id
                """,
                (project_id, file_path, error_signature, max(1, int(occurrences_90d))),
            )
            return int(cur.fetchone()[0])

    def get_project_archaeology(self, project_id: str) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM code_archaeology_signals WHERE project_id = %s", (project_id,))
            signals = [dict(r) for r in cur.fetchall()]
            cur.execute("SELECT * FROM implicit_coupling_edges WHERE project_id = %s", (project_id,))
            edges = [
                {
                    **dict(r),
                    "co_change_ratio": float(r["co_change_ratio"]),
                }
                for r in cur.fetchall()
            ]
            cur.execute(
                "SELECT * FROM prod_error_bindings WHERE project_id = %s ORDER BY occurrences_90d DESC",
                (project_id,),
            )
            errors = [dict(r) for r in cur.fetchall()]
        return {"signals": signals, "implicit_edges": edges, "prod_errors": errors}

    # --- ADLC 2.6: Mutation Gate Persistence ---
    def record_mutation_gate_run(
        self,
        *,
        mutation_run_id: str,
        project_id: str,
        run_id: str | None,
        result: dict[str, Any],
    ) -> str:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO mutation_gate_runs (
                    mutation_run_id, project_id, run_id, diff_sha256, total_mutants,
                    killed_count, survived_count, mutation_score, verdict, exec_ms
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    mutation_run_id,
                    project_id,
                    run_id,
                    result["diff_sha256"],
                    int(result["total_mutants"]),
                    int(result["killed_count"]),
                    int(result["survived_count"]),
                    float(result["mutation_score"]),
                    result["verdict"],
                    float(result.get("exec_ms", 0.0)),
                ),
            )
            for s in result.get("survivors", []):
                cur.execute(
                    """
                    INSERT INTO mutation_survivors (
                        mutation_run_id, mutant_id, file_path, line_no, operator_type,
                        original_snippet, mutated_snippet, is_critical_path
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        mutation_run_id,
                        s["mutant_id"],
                        s["file_path"],
                        int(s["line_no"]),
                        s["operator_type"],
                        s["original_snippet"],
                        s["mutated_snippet"],
                        bool(s.get("is_critical_path", False)),
                    ),
                )
        return mutation_run_id

    # --- ADLC 2.8: Evidence-Only Arbitration Persistence ---
    def record_arbitration_session(
        self,
        *,
        session_id: str,
        project_id: str,
        run_id: str | None,
        report: dict[str, Any],
    ) -> str:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO arbitration_sessions (
                    session_id, project_id, run_id, protocol_mode, context_sha256,
                    status, winner_family, short_circuited, regression_tests_harvested
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    session_id,
                    project_id,
                    run_id,
                    report["protocol_mode"],
                    report["context_sha256"],
                    report["status"],
                    report.get("winner_family"),
                    bool(report.get("short_circuited", False)),
                    int(report.get("regression_tests_harvested", 0)),
                ),
            )
            for kill in report.get("valid_kills", []):
                cur.execute(
                    """
                    INSERT INTO arbitration_artifacts (
                        session_id, round_no, author_family, target_family,
                        payload_diff, sandbox_verdict, is_valid_kill
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, TRUE)
                    """,
                    (
                        session_id,
                        2,
                        kill["author_family"],
                        kill["target_family"],
                        kill["test_code"],
                        json.dumps(
                            {
                                "self_pass": kill["self_pass"],
                                "target_fail": kill["target_fail"],
                                "exec_ms": kill["exec_ms"],
                            }
                        ),
                    ),
                )
        return session_id

    # --- ADLC 3.0: Progressive Rule Crystallizer Persistence ---
    def upsert_crystallized_rule(
        self,
        *,
        rule_id: str,
        project_id: str,
        tier: str,
        source_type: str,
        source_ref_id: str,
        engine: str,
        rule_payload: str,
        rule_sha256: str,
        status: str = "SHADOW",
        approved_by: str | None = None,
    ) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO crystallized_rules (
                    rule_id, project_id, tier, source_type, source_ref_id,
                    engine, rule_payload, rule_sha256, status, approved_by, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
                ON CONFLICT (rule_sha256) DO UPDATE SET
                    status = EXCLUDED.status,
                    approved_by = COALESCE(EXCLUDED.approved_by, crystallized_rules.approved_by),
                    updated_at = CURRENT_TIMESTAMP
                RETURNING rule_id, status
                """,
                (
                    rule_id,
                    project_id,
                    tier,
                    source_type,
                    source_ref_id,
                    engine,
                    rule_payload,
                    rule_sha256,
                    status,
                    approved_by,
                ),
            )
            rid, st = cur.fetchone()
        return {"rule_id": rid, "status": st, "rule_sha256": rule_sha256}

    def list_crystallized_rules(
        self, *, project_id: str | None = None, statuses: tuple[str, ...] | None = None
    ) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if project_id and statuses:
                cur.execute(
                    """
                    SELECT * FROM crystallized_rules
                    WHERE (project_id = %s OR tier IN ('stack_domain', 'global_dna'))
                      AND status = ANY(%s)
                    ORDER BY created_at DESC
                    """,
                    (project_id, list(statuses)),
                )
            elif project_id:
                cur.execute(
                    """
                    SELECT * FROM crystallized_rules
                    WHERE (project_id = %s OR tier IN ('stack_domain', 'global_dna'))
                    ORDER BY created_at DESC
                    """,
                    (project_id,),
                )
            elif statuses:
                cur.execute(
                    "SELECT * FROM crystallized_rules WHERE status = ANY(%s) ORDER BY created_at DESC",
                    (list(statuses),),
                )
            else:
                cur.execute("SELECT * FROM crystallized_rules ORDER BY created_at DESC")
            return [dict(r) for r in cur.fetchall()]

    def record_rule_execution(
        self,
        *,
        rule_id: str,
        run_id: str | None,
        verdict: str,
        waive_reason: str = "",
        exec_ms: int = 0,
    ) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO rule_execution_logs (rule_id, run_id, verdict, waive_reason, exec_ms)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (rule_id, run_id, verdict, waive_reason, int(exec_ms)),
            )
            if verdict in ("HIT_BLOCKED", "HIT_SHADOW"):
                cur.execute(
                    """
                    UPDATE crystallized_rules
                    SET tp_count = tp_count + 1, last_triggered_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                    WHERE rule_id = %s
                    RETURNING rule_id, status, tp_count, fp_count
                    """,
                    (rule_id,),
                )
            elif verdict == "HIT_WAIVED_FP":
                cur.execute(
                    """
                    UPDATE crystallized_rules
                    SET fp_count = fp_count + 1, updated_at = CURRENT_TIMESTAMP
                    WHERE rule_id = %s
                    RETURNING rule_id, status, tp_count, fp_count
                    """,
                    (rule_id,),
                )
            else:
                cur.execute(
                    "SELECT rule_id, status, tp_count, fp_count FROM crystallized_rules WHERE rule_id = %s",
                    (rule_id,),
                )
            row = cur.fetchone()
        return dict(row) if row else {"rule_id": rule_id, "status": "UNKNOWN", "tp_count": 0, "fp_count": 0}

    def promote_crystallized_rule(
        self,
        *,
        rule_id: str,
        target_status: str = "ACTIVE",
        approved_by: str,
        target_tier: str | None = None,
    ) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if target_tier:
                cur.execute(
                    """
                    UPDATE crystallized_rules
                    SET status = %s, tier = %s, approved_by = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE rule_id = %s
                    RETURNING rule_id, tier, status, approved_by
                    """,
                    (target_status, target_tier, approved_by, rule_id),
                )
            else:
                cur.execute(
                    """
                    UPDATE crystallized_rules
                    SET status = %s, approved_by = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE rule_id = %s
                    RETURNING rule_id, tier, status, approved_by
                    """,
                    (target_status, approved_by, rule_id),
                )
            row = cur.fetchone()
        return dict(row) if row else None

    def run_crystallized_rules_decay(
        self,
        *,
        min_precision: float = 0.85,
        min_precision_samples: int = 5,
        stale_days_threshold: int = 180,
    ) -> dict[str, Any]:
        from app.rule_crystallizer import evaluate_dual_axis_decay

        transitions: list[dict[str, Any]] = []
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT rule_id, status, tp_count, fp_count, last_triggered_at FROM crystallized_rules")
            rows = [dict(r) for r in cur.fetchall()]
            for r in rows:
                ev = evaluate_dual_axis_decay(
                    status=r["status"],
                    tp_count=int(r["tp_count"]),
                    fp_count=int(r["fp_count"]),
                    last_triggered_at=r["last_triggered_at"],
                    min_precision=min_precision,
                    min_precision_samples=min_precision_samples,
                    stale_days_threshold=stale_days_threshold,
                )
                cur.execute(
                    "UPDATE crystallized_rules SET status = %s, decay_weight = %s, updated_at = CURRENT_TIMESTAMP WHERE rule_id = %s",
                    (ev["new_status"], ev["decay_weight"], r["rule_id"]),
                )
                if ev["changed"]:
                    transitions.append({"rule_id": r["rule_id"], **ev})
        return {"scanned_count": len(rows), "transitions_count": len(transitions), "transitions": transitions}

    # --- ADLC 3.1: Phase 0 Discovery & Domain Knowledge Squad ---
    def upsert_discovery_artifact(
        self,
        *,
        project_id: str,
        artifact_kind: str,
        status: str,
        readiness_score: float,
        content_sha256: str,
        markdown_content: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO discovery_artifacts (
                    project_id, artifact_kind, status, readiness_score,
                    content_sha256, markdown_content, payload_json
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (project_id, artifact_kind) DO UPDATE SET
                    status = EXCLUDED.status,
                    readiness_score = EXCLUDED.readiness_score,
                    content_sha256 = EXCLUDED.content_sha256,
                    markdown_content = EXCLUDED.markdown_content,
                    payload_json = EXCLUDED.payload_json,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING artifact_id, project_id, artifact_kind, status, readiness_score, content_sha256, updated_at
                """,
                (
                    project_id,
                    artifact_kind,
                    status,
                    float(readiness_score),
                    content_sha256,
                    markdown_content,
                    json.dumps(payload, ensure_ascii=False),
                ),
            )
            row = dict(cur.fetchone())
        row["readiness_score"] = float(row["readiness_score"])
        return row

    def list_discovery_artifacts(self, project_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT artifact_id, project_id, artifact_kind, status, readiness_score,
                       content_sha256, markdown_content, payload_json, created_at, updated_at
                FROM discovery_artifacts
                WHERE project_id = %s
                ORDER BY artifact_kind ASC
                """,
                (project_id,),
            )
            rows = [dict(r) for r in cur.fetchall()]
        for r in rows:
            r["readiness_score"] = float(r["readiness_score"])
        return rows

    def get_discovery_artifacts_map(self, project_id: str) -> dict[str, dict[str, Any]]:
        return {row["artifact_kind"]: row for row in self.list_discovery_artifacts(project_id)}

    # --- ADLC 3.2: Pluggable Runner Protocol (Work Orders & External Runners) ---
    def upsert_registered_runner(
        self,
        *,
        worker_id: str,
        runner_type: str = "cliproxy_openai",
        capabilities: list[str] | None = None,
        status: str = "ONLINE",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO registered_runners (worker_id, runner_type, capabilities, status, metadata_json, last_heartbeat_at)
                VALUES (%s, %s, %s::jsonb, %s, %s::jsonb, CURRENT_TIMESTAMP)
                ON CONFLICT (worker_id) DO UPDATE SET
                    runner_type = EXCLUDED.runner_type,
                    capabilities = EXCLUDED.capabilities,
                    status = EXCLUDED.status,
                    metadata_json = EXCLUDED.metadata_json,
                    last_heartbeat_at = CURRENT_TIMESTAMP
                RETURNING worker_id, runner_type, capabilities, status, metadata_json, last_heartbeat_at, created_at
                """,
                (
                    worker_id,
                    runner_type,
                    json.dumps(capabilities or [], ensure_ascii=False),
                    status,
                    json.dumps(metadata or {}, ensure_ascii=False),
                ),
            )
            return dict(cur.fetchone())

    def list_registered_runners(self) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT worker_id, runner_type, capabilities, status, metadata_json, last_heartbeat_at, created_at
                FROM registered_runners
                ORDER BY last_heartbeat_at DESC
                """
            )
            return [dict(r) for r in cur.fetchall()]

    def create_work_order(
        self,
        *,
        order_id: str,
        run_id: str,
        project_id: str,
        repo_url: str,
        base_branch: str,
        target_branch: str,
        goal: str,
        spec_markdown: str,
        allowed_paths: list[str],
        allow_privileged_paths: bool,
        verify_commands: list[Any],
        assigned_model: str,
        assigned_family: str,
        reviewer_model: str,
        reviewer_family: str,
        model_source: str,
        max_retries: int,
        context_pack: dict[str, Any],
    ) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO audit_runs (run_id, goal_description, status, route_mode)
                VALUES (%s, %s, 'IN_PROGRESS', 'work_order')
                ON CONFLICT (run_id) DO NOTHING
                """,
                (run_id, goal[:500]),
            )
            cur.execute(
                """
                INSERT INTO work_orders (
                    order_id, run_id, project_id, repo_url, base_branch, target_branch,
                    goal, spec_markdown, allowed_paths, allow_privileged_paths, verify_commands,
                    assigned_model, assigned_family, reviewer_model, reviewer_family, model_source,
                    status, attempt, max_retries, context_pack
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, %s::jsonb, %s, %s::jsonb,
                    %s, %s, %s, %s, %s,
                    'QUEUED', 1, %s, %s::jsonb
                )
                RETURNING *
                """,
                (
                    order_id,
                    run_id,
                    project_id,
                    repo_url,
                    base_branch,
                    target_branch,
                    goal,
                    spec_markdown,
                    json.dumps(allowed_paths, ensure_ascii=False),
                    allow_privileged_paths,
                    json.dumps(verify_commands, ensure_ascii=False),
                    assigned_model,
                    assigned_family,
                    reviewer_model,
                    reviewer_family,
                    model_source,
                    int(max_retries),
                    json.dumps(context_pack, ensure_ascii=False),
                ),
            )
            return dict(cur.fetchone())

    def get_work_order(self, order_id: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM work_orders WHERE order_id = %s", (order_id,))
            row = cur.fetchone()
        return dict(row) if row else None

    def get_work_order_by_hitl(self, hitl_approval_id: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM work_orders WHERE hitl_approval_id = %s", (hitl_approval_id,))
            row = cur.fetchone()
        return dict(row) if row else None

    def list_work_orders(
        self,
        *,
        project_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        status_norm = status.strip().upper() if status else None
        lim = max(1, min(200, int(limit)))
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT * FROM work_orders
                WHERE (%s IS NULL OR project_id = %s)
                  AND (%s IS NULL OR status = %s)
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (project_id, project_id, status_norm, status_norm, lim),
            )
            return [dict(r) for r in cur.fetchall()]

    def lease_next_work_order(
        self,
        *,
        worker_id: str,
        project_id: str | None = None,
        lease_ttl_sec: int = 300,
    ) -> dict[str, Any] | None:
        """Atomically lease the oldest QUEUED (or expired LEASED) Work Order using FOR UPDATE SKIP LOCKED."""
        lease_until = datetime.now(UTC) + timedelta(seconds=max(30, int(lease_ttl_sec)))
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT order_id
                FROM work_orders
                WHERE (
                    status = 'QUEUED'
                    OR (status = 'LEASED' AND lease_expires_at IS NOT NULL AND lease_expires_at < CURRENT_TIMESTAMP)
                )
                  AND (%s IS NULL OR project_id = %s)
                ORDER BY created_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
                """,
                (project_id, project_id),
            )
            picked = cur.fetchone()
            if not picked:
                return None
            cur.execute(
                """
                UPDATE work_orders
                SET status = 'LEASED',
                    leased_by = %s,
                    lease_expires_at = %s,
                    updated_at = CURRENT_TIMESTAMP
                WHERE order_id = %s
                RETURNING *
                """,
                (worker_id, lease_until, picked["order_id"]),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def heartbeat_work_order(
        self,
        *,
        order_id: str,
        worker_id: str,
        lease_ttl_sec: int = 300,
    ) -> dict[str, Any] | None:
        lease_until = datetime.now(UTC) + timedelta(seconds=max(30, int(lease_ttl_sec)))
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                UPDATE registered_runners
                SET status = 'ONLINE', last_heartbeat_at = CURRENT_TIMESTAMP
                WHERE worker_id = %s
                """,
                (worker_id,),
            )
            cur.execute(
                """
                UPDATE work_orders
                SET lease_expires_at = %s, updated_at = CURRENT_TIMESTAMP
                WHERE order_id = %s AND leased_by = %s AND status = 'LEASED'
                RETURNING *
                """,
                (lease_until, order_id, worker_id),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def update_work_order_after_verification(
        self,
        *,
        order_id: str,
        new_status: str,
        submission: dict[str, Any],
        verification: dict[str, Any],
        diff_sha256: str,
        attempt: int,
        context_pack: dict[str, Any],
        hitl_approval_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                UPDATE work_orders
                SET status = %s,
                    submission_json = %s::jsonb,
                    verification_json = %s::jsonb,
                    diff_sha256 = %s,
                    attempt = %s,
                    context_pack = %s::jsonb,
                    hitl_approval_id = COALESCE(%s, hitl_approval_id),
                    leased_by = CASE WHEN %s = 'QUEUED' THEN NULL ELSE leased_by END,
                    lease_expires_at = CASE WHEN %s = 'QUEUED' THEN NULL ELSE lease_expires_at END,
                    updated_at = CURRENT_TIMESTAMP
                WHERE order_id = %s
                RETURNING *
                """,
                (
                    new_status,
                    json.dumps(submission, ensure_ascii=False),
                    json.dumps(verification, ensure_ascii=False),
                    diff_sha256,
                    int(attempt),
                    json.dumps(context_pack, ensure_ascii=False),
                    hitl_approval_id,
                    new_status,
                    new_status,
                    order_id,
                ),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def resolve_work_order_hitl(
        self,
        *,
        hitl_approval_id: str,
        decision: str,
        requeue_feedback: str | None = None,
    ) -> dict[str, Any] | None:
        existing = self.get_work_order_by_hitl(hitl_approval_id)
        if not existing:
            return None
        new_status = "APPROVED" if decision == "APPROVED" else ("QUEUED" if requeue_feedback else "REJECTED")
        ctx = dict(existing.get("context_pack") or {})
        new_attempt = int(existing.get("attempt") or 1)
        if requeue_feedback and decision == "REJECTED":
            ctx["previous_failure_feedback"] = f"PO_HITL_REJECTED: {requeue_feedback}"
            new_attempt += 1
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                UPDATE work_orders
                SET status = %s,
                    attempt = %s,
                    context_pack = %s::jsonb,
                    leased_by = CASE WHEN %s = 'QUEUED' THEN NULL ELSE leased_by END,
                    lease_expires_at = CASE WHEN %s = 'QUEUED' THEN NULL ELSE lease_expires_at END,
                    updated_at = CURRENT_TIMESTAMP
                WHERE order_id = %s
                RETURNING *
                """,
                (
                    new_status,
                    new_attempt,
                    json.dumps(ctx, ensure_ascii=False),
                    new_status,
                    new_status,
                    existing["order_id"],
                ),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    # --- ADLC 3.3: Autonomous Skill Registry Telemetry & External Proposals ---
    def get_skill_telemetry_map(self) -> dict[str, dict[str, Any]]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM skill_telemetry ORDER BY skill_id ASC")
            rows = [dict(r) for r in cur.fetchall()]
        return {str(r["skill_id"]): r for r in rows}

    def record_skill_outcome(
        self,
        *,
        skill_id: str,
        passed: bool,
        is_first_pass: bool,
        tokens_overhead: int = 0,
    ) -> dict[str, Any]:
        fp_inc = 1 if (passed and is_first_pass) else 0
        retry_inc = 1 if (passed and not is_first_pass) else 0
        fail_inc = 0 if passed else 1
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO skill_telemetry (
                    skill_id, status, applied_count, first_pass_count, retry_count,
                    failure_count, total_tokens_overhead, last_applied_at, updated_at
                )
                VALUES (%s, 'ACTIVE', 1, %s, %s, %s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT (skill_id) DO UPDATE SET
                    applied_count = skill_telemetry.applied_count + 1,
                    first_pass_count = skill_telemetry.first_pass_count + EXCLUDED.first_pass_count,
                    retry_count = skill_telemetry.retry_count + EXCLUDED.retry_count,
                    failure_count = skill_telemetry.failure_count + EXCLUDED.failure_count,
                    total_tokens_overhead = skill_telemetry.total_tokens_overhead + EXCLUDED.total_tokens_overhead,
                    last_applied_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING *
                """,
                (skill_id, fp_inc, retry_inc, fail_inc, max(0, int(tokens_overhead))),
            )
            return dict(cur.fetchone())

    def upsert_skill_proposal(
        self,
        *,
        proposal_id: str,
        project_id: str,
        skill_name: str,
        role: str,
        source_repo: str,
        source_url: str,
        trust_tier: str,
        license_verdict: str,
        safety_passed: bool,
        recommended_action: str,
        status: str,
        rationale: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO skill_proposals (
                    proposal_id, project_id, skill_name, role, source_repo, source_url,
                    trust_tier, license_verdict, safety_passed, recommended_action,
                    status, rationale, payload_json
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (project_id, skill_name, source_repo) DO UPDATE SET
                    role = EXCLUDED.role,
                    source_url = EXCLUDED.source_url,
                    trust_tier = EXCLUDED.trust_tier,
                    license_verdict = EXCLUDED.license_verdict,
                    safety_passed = EXCLUDED.safety_passed,
                    recommended_action = EXCLUDED.recommended_action,
                    status = CASE
                        WHEN skill_proposals.status IN ('ADOPTED', 'REJECTED') THEN skill_proposals.status
                        ELSE EXCLUDED.status
                    END,
                    rationale = EXCLUDED.rationale,
                    payload_json = EXCLUDED.payload_json,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING *
                """,
                (
                    proposal_id,
                    project_id,
                    skill_name,
                    role,
                    source_repo,
                    source_url,
                    trust_tier,
                    license_verdict,
                    bool(safety_passed),
                    recommended_action,
                    status,
                    rationale,
                    json.dumps(payload, ensure_ascii=False),
                ),
            )
            return dict(cur.fetchone())

    def list_skill_proposals(
        self,
        *,
        project_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        status_norm = status.strip().upper() if status else None
        lim = max(1, min(200, int(limit)))
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT * FROM skill_proposals
                WHERE (%s IS NULL OR project_id = %s)
                  AND (%s IS NULL OR status = %s)
                ORDER BY updated_at DESC
                LIMIT %s
                """,
                (project_id, project_id, status_norm, status_norm, lim),
            )
            return [dict(r) for r in cur.fetchall()]

    def decide_skill_proposal(
        self,
        *,
        proposal_id: str,
        target_status: str,
        approved_by: str,
        rationale: str | None = None,
    ) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                UPDATE skill_proposals
                SET status = %s,
                    approved_by = %s,
                    rationale = COALESCE(NULLIF(%s, ''), rationale),
                    updated_at = CURRENT_TIMESTAMP
                WHERE proposal_id = %s
                RETURNING *
                """,
                (target_status, approved_by, rationale or "", proposal_id),
            )
            row = cur.fetchone()
        return dict(row) if row else None



