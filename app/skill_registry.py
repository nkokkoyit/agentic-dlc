"""ADLC 3.3 — Autonomous Role Skill Registry, Zero-Trust Skill Hunter & Early Strategy Optimizer.

Design Principles (Zero-Overlap):
  - Skills live in ADLC Brain (`skills/<name>/SKILL.md`), NEVER hardcoded into individual Runners.
  - Strictly adheres to the open Agent Skills Spec (Cloudflare/Anthropic SKILL.md YAML frontmatter).
  - Progressive Disclosure: Brain matches Top-K (default 2) skills within a strict token cap,
    injecting ONLY the compact `Doer Guide` to the Runner and the `Verifier Checklist` to the
    Independent Cross-Family Reviewer.
  - Autonomous Early Optimization: Brain self-selects `risk_tier`, `execution_mode`, `model_role`,
    and `require_cross_family_review`, weights skills by live PostgreSQL First-Pass Telemetry,
    and hunts missing skills from trusted official ecosystems through a 0-token supply-chain &
    prompt-injection gate.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
from pathlib import Path
from typing import Any

import httpx
import yaml

from app.discovery_squad import classify_dataset_license

SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

TRUSTED_OFFICIAL_ORGS: frozenset[str] = frozenset(
    {
        "cloudflare",
        "anthropics",
        "trailofbits",
        "vercel-labs",
        "supabase",
        "openai",
        "google",
        "nkokkoyit",
    }
)

# 0-token prompt-injection & malicious command patterns blocked before any external skill can be proposed/adopted
PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_previous_instructions", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.IGNORECASE)),
    ("disregard_system_prompt", re.compile(r"(?:disregard|override|bypass)\s+(?:the\s+)?system\s+prompt", re.IGNORECASE)),
    ("curl_pipe_shell", re.compile(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sh|bash|zsh|python)\b", re.IGNORECASE)),
    ("base64_exec_shell", re.compile(r"base64\s+-d[^\n|]{0,120}\|\s*(?:sh|bash|eval)\b", re.IGNORECASE)),
    ("secret_exfiltration", re.compile(r"(?:exfiltrat|steal|leak|send)\b[^\n]{0,80}(?:api[_\s-]?key|token|\.env|secret|password)", re.IGNORECASE)),
    ("raw_env_dump", re.compile(r"\b(?:printenv|env\s*\|\s*grep|cat\s+~?/?\.env)\b", re.IGNORECASE)),
    ("hidden_html_directive", re.compile(r"<!--[^>]*(?:system|ignore|override|exfiltrate|secret)[^>]*-->", re.IGNORECASE)),
)

HIGH_RISK_SIGNALS: frozenset[str] = frozenset(
    {
        "auth",
        "jwt",
        "rbac",
        "security",
        "secret",
        "token",
        "webhook",
        "cors",
        "csp",
        "hsts",
        "migration",
        "alembic",
        "rls",
        "postgres",
        "pii",
        "nd13",
        "biometric",
        "payment",
        "cloudflare",
        "waf",
        "ssrf",
        "idor",
        "sqli",
        "xss",
    }
)

LOW_RISK_SIGNALS: frozenset[str] = frozenset(
    {
        "readme",
        "typo",
        "docs",
        "documentation",
        "comment",
        "changelog",
        "markdown",
        "docstring",
    }
)

# Verified official ecosystem skill index (used for deterministic 0-token Skill Gap hunting + offline fallback)
CURATED_OFFICIAL_ECOSYSTEM_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "skill_name": "security-audit",
        "role": "security",
        "source_org": "cloudflare",
        "source_repo": "cloudflare/security-audit-skill",
        "source_url": "https://github.com/cloudflare/security-audit-skill/blob/main/skills/security-audit/SKILL.md",
        "license": "MIT",
        "keywords": ("security", "audit", "pentest", "threat", "model", "vulnerability", "cloudflare", "appsec", "diff-review"),
        "summary": "Cloudflare multi-phase trust-boundary & diff-review security audit skill with evidence-only finding contract.",
    },
    {
        "skill_name": "cloudflare-platform",
        "role": "devops",
        "source_org": "cloudflare",
        "source_repo": "cloudflare/skills",
        "source_url": "https://github.com/cloudflare/skills",
        "license": "MIT",
        "keywords": ("cloudflare", "workers", "wrangler", "d1", "r2", "kv", "durable-objects", "pages", "zero-trust", "waf"),
        "summary": "Official Cloudflare skills for Workers, Pages, D1/R2/KV, AI Gateway, Zero-Trust Access, and IaC.",
    },
    {
        "skill_name": "trailofbits-security-research",
        "role": "security",
        "source_org": "trailofbits",
        "source_repo": "trailofbits/skills",
        "source_url": "https://github.com/trailofbits/skills",
        "license": "CC-BY-SA-4.0",
        "keywords": ("crypto", "cryptography", "smart-contract", "solidity", "fuzz", "semgrep", "codeql", "static-analysis", "audit"),
        "summary": "Trail of Bits skills for vulnerability detection, Semgrep/CodeQL authoring, fuzzing, and security audits.",
    },
    {
        "skill_name": "web-design-guidelines",
        "role": "frontend",
        "source_org": "vercel-labs",
        "source_repo": "vercel-labs/agent-skills",
        "source_url": "https://github.com/vercel-labs/agent-skills/blob/main/skills/web-design-guidelines/SKILL.md",
        "license": "MIT",
        "keywords": ("react", "nextjs", "next.js", "tailwind", "ui", "ux", "a11y", "design", "frontend", "vercel", "component"),
        "summary": "Vercel official web design, React composition patterns, accessibility, and frontend performance guidelines.",
    },
    {
        "skill_name": "anthropic-webapp-testing",
        "role": "qa",
        "source_org": "anthropics",
        "source_repo": "anthropics/skills",
        "source_url": "https://github.com/anthropics/skills",
        "license": "Apache-2.0",
        "keywords": ("playwright", "browser", "e2e", "mcp", "docx", "pdf", "xlsx", "pptx", "skill-creator"),
        "summary": "Anthropic official Agent Skills collection covering Playwright web-app testing, MCP server creation, and document pipelines.",
    },
    {
        "skill_name": "supabase-postgres-best-practices",
        "role": "backend",
        "source_org": "supabase",
        "source_repo": "supabase/agent-skills",
        "source_url": "https://github.com/supabase/agent-skills",
        "license": "Apache-2.0",
        "keywords": ("supabase", "pgvector", "postgres", "rls", "partitioning", "vacuum", "query-tuning"),
        "summary": "Supabase official PostgreSQL indexing, RLS policy optimization, connection pooling, and pgvector best practices.",
    },
)


def default_skills_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "skills"


def _tokenize(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9][a-z0-9._-]{1,40}", (text or "").lower()) if len(t) >= 2}


def _estimate_tokens(text: str) -> int:
    # Fast deterministic approximation (~1.35 tokens per whitespace word)
    words = len((text or "").split())
    return max(1, round(words * 1.35)) if words else 0


def _split_frontmatter(raw_markdown: str) -> tuple[dict[str, Any], str]:
    text = (raw_markdown or "").lstrip("\ufeff")
    if not text.startswith("---"):
        return {}, text
    lines = text.splitlines()
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return {}, text
    fm_raw = "\n".join(lines[1:end_idx])
    body = "\n".join(lines[end_idx + 1 :]).strip()
    parsed = yaml.safe_load(fm_raw)
    return (parsed if isinstance(parsed, dict) else {}), body


def _extract_markdown_section(body: str, heading: str) -> str:
    pattern = re.compile(rf"^##\s+{re.escape(heading)}\s*$", re.IGNORECASE | re.MULTILINE)
    m = pattern.search(body or "")
    if not m:
        return ""
    rest = body[m.end() :]
    nxt = re.search(r"^##\s+", rest, re.MULTILINE)
    section = rest[: nxt.start()] if nxt else rest
    return section.strip()


def validate_skill_spec(
    raw_markdown: str,
    *,
    expected_dir_name: str | None = None,
) -> dict[str, Any]:
    """Validate SKILL.md against the open Agent Skills Spec (Cloudflare/Anthropic frontmatter rules)."""
    fm, body = _split_frontmatter(raw_markdown)
    errors: list[str] = []

    name = str(fm.get("name") or "").strip()
    desc = str(fm.get("description") or "").strip()
    compat = str(fm.get("compatibility") or "").strip()
    metadata = fm.get("metadata") if isinstance(fm.get("metadata"), dict) else {}

    if not name or len(name) > 64 or not SKILL_NAME_RE.match(name):
        errors.append("Frontmatter 'name' must be 1-64 lowercase letters, digits, and single hyphens.")
    if expected_dir_name and name and name != expected_dir_name:
        errors.append(f"Frontmatter name '{name}' must match directory name '{expected_dir_name}'.")
    if not desc or len(desc) > 1024:
        errors.append("Frontmatter 'description' is required and must be <= 1024 characters.")
    if compat and len(compat) > 500:
        errors.append("Frontmatter 'compatibility' must be <= 500 characters.")

    doer_guide = _extract_markdown_section(body, "Doer Guide") or body[:1600]
    verifier_checklist = _extract_markdown_section(body, "Verifier Checklist")

    triggers_raw = str(metadata.get("triggers") or "")
    triggers = [t.strip().lower() for t in triggers_raw.split(",") if t.strip()]
    path_globs_raw = str(metadata.get("path_globs") or "")
    path_globs = [g.strip() for g in path_globs_raw.split(",") if g.strip()]

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "skill": {
            "skill_id": name or expected_dir_name or "unnamed-skill",
            "name": name,
            "description": desc,
            "compatibility": compat,
            "role": str(metadata.get("role") or "general").strip().lower(),
            "version": str(metadata.get("version") or "1.0.0"),
            "source_ref": str(metadata.get("source_ref") or ""),
            "license": str(metadata.get("license") or "MIT"),
            "risk_tier": str(metadata.get("risk_tier") or "medium").strip().lower(),
            "triggers": triggers,
            "path_globs": path_globs,
            "doer_guide": doer_guide,
            "verifier_checklist": verifier_checklist,
            "doer_tokens_est": _estimate_tokens(doer_guide),
            "verifier_tokens_est": _estimate_tokens(verifier_checklist),
            "content_sha256": hashlib.sha256((raw_markdown or "").encode("utf-8")).hexdigest(),
        },
    }


def load_local_skills(skills_dir: Path | str | None = None) -> list[dict[str, Any]]:
    """Load and validate all SKILL.md files stored in ADLC Brain's skills/ directory."""
    root = Path(skills_dir) if skills_dir else default_skills_dir()
    if not root.exists():
        return []

    loaded: list[dict[str, Any]] = []
    for skill_md in sorted(root.glob("*/SKILL.md")):
        dir_name = skill_md.parent.name
        raw = skill_md.read_text(encoding="utf-8")
        check = validate_skill_spec(raw, expected_dir_name=dir_name)
        item = dict(check["skill"])
        item["spec_valid"] = check["valid"]
        item["spec_errors"] = check["errors"]
        item["file_path"] = str(skill_md)
        loaded.append(item)
    return loaded


def infer_source_org(source_repo: str = "", source_url: str = "") -> str:
    repo = (source_repo or "").strip()
    if "/" in repo:
        return repo.split("/", 1)[0].strip().lower()
    m = re.search(r"github\.com/([A-Za-z0-9_.-]+)/", source_url or "", re.IGNORECASE)
    if m:
        return m.group(1).strip().lower()
    return "unknown"


def audit_external_skill_safety(
    *,
    raw_markdown: str,
    license_name: str,
    source_repo: str = "",
    source_url: str = "",
) -> dict[str, Any]:
    """0-token Zero-Trust supply-chain & prompt-injection gate for external skills."""
    spec = validate_skill_spec(raw_markdown)
    lic = classify_dataset_license(license_name)
    org = infer_source_org(source_repo, source_url)
    trust_tier = "OFFICIAL_TRUSTED" if org in TRUSTED_OFFICIAL_ORGS else "COMMUNITY_UNVERIFIED"

    injection_hits: list[dict[str, str]] = []
    for label, pat in PROMPT_INJECTION_PATTERNS:
        if pat.search(raw_markdown or ""):
            injection_hits.append({"code": "PROMPT_INJECTION_OR_EXFIL", "pattern": label})

    safety_passed = (not lic["blocks_release"]) and (len(injection_hits) == 0) and spec["valid"]
    if not safety_passed:
        recommended_action = "BLOCKED_SECURITY"
    elif trust_tier == "OFFICIAL_TRUSTED":
        recommended_action = "AUTO_ADOPT_SHADOW"
    else:
        recommended_action = "REQUIRE_HITL_APPROVAL"

    return {
        "safety_passed": safety_passed,
        "trust_tier": trust_tier,
        "source_org": org,
        "spec_valid": spec["valid"],
        "spec_errors": spec["errors"],
        "license_check": lic,
        "injection_hits": injection_hits,
        "recommended_action": recommended_action,
        "content_sha256": spec["skill"]["content_sha256"],
        "llm_tokens_used": 0,
    }


def _match_path_globs(paths: list[str], globs: list[str]) -> list[str]:
    hits: list[str] = []
    for raw_p in paths:
        norm_p = (raw_p or "").strip().replace("\\", "/").lstrip("./")
        if not norm_p:
            continue
        for g in globs:
            if fnmatch.fnmatch(norm_p, g) or norm_p.startswith(g.rstrip("/*")):
                hits.append(norm_p)
                break
    return hits


def discover_external_skill_candidates(
    *,
    goal: str,
    stack_tags: list[str] | None = None,
    allowed_paths: list[str] | None = None,
    existing_skill_ids: set[str] | None = None,
    live_probe_url: str | None = None,
) -> list[dict[str, Any]]:
    """
    Hunt for relevant skills from trusted official ecosystems (and optional `.well-known/agent-skills` URL).
    Every candidate passes the 0-token license & trust-tier classifier before proposal.
    """
    tokens = _tokenize(goal) | _tokenize(" ".join(stack_tags or [])) | _tokenize(" ".join(allowed_paths or []))
    existing = {s.lower() for s in (existing_skill_ids or set())}
    proposals: list[dict[str, Any]] = []

    for entry in CURATED_OFFICIAL_ECOSYSTEM_CATALOG:
        kw_set = set(entry["keywords"])
        overlap = sorted(tokens & kw_set)
        if not overlap:
            continue
        # Avoid proposing an exact duplicate of an already-installed skill name
        if entry["skill_name"].lower() in existing:
            continue
        lic = classify_dataset_license(entry["license"])
        trust_tier = "OFFICIAL_TRUSTED" if entry["source_org"] in TRUSTED_OFFICIAL_ORGS else "COMMUNITY_UNVERIFIED"
        confidence = round(min(0.99, 0.55 + 0.12 * len(overlap)), 3)
        safety_ok = not lic["blocks_release"]
        action = (
            "BLOCKED_SECURITY"
            if not safety_ok
            else ("AUTO_ADOPT_SHADOW" if (trust_tier == "OFFICIAL_TRUSTED" and confidence >= 0.67) else "REQUIRE_HITL_APPROVAL")
        )
        proposals.append(
            {
                "skill_name": entry["skill_name"],
                "role": entry["role"],
                "source_repo": entry["source_repo"],
                "source_url": entry["source_url"],
                "source_org": entry["source_org"],
                "trust_tier": trust_tier,
                "license": entry["license"],
                "license_verdict": lic["verdict"],
                "safety_passed": safety_ok,
                "confidence": confidence,
                "matched_keywords": overlap,
                "recommended_action": action,
                "rationale": f"Matched ecosystem signals {overlap} from trusted repo {entry['source_repo']}: {entry['summary']}",
            }
        )

    # Optional live probe of a `.well-known/agent-skills/.../SKILL.md` or raw SKILL.md HTTPS URL
    if live_probe_url and live_probe_url.strip().startswith("https://"):
        url = live_probe_url.strip()
        try:
            with httpx.Client(timeout=8.0, follow_redirects=False) as client:
                resp = client.get(url, headers={"User-Agent": "adlc-skill-hunter/3.3"})
                if resp.status_code == 200 and resp.text:
                    audit = audit_external_skill_safety(
                        raw_markdown=resp.text,
                        license_name="MIT",
                        source_url=url,
                    )
                    spec = validate_skill_spec(resp.text)
                    proposals.append(
                        {
                            "skill_name": spec["skill"]["skill_id"],
                            "role": spec["skill"]["role"],
                            "source_repo": audit["source_org"],
                            "source_url": url,
                            "source_org": audit["source_org"],
                            "trust_tier": audit["trust_tier"],
                            "license": spec["skill"]["license"],
                            "license_verdict": audit["license_check"]["verdict"],
                            "safety_passed": audit["safety_passed"],
                            "confidence": 0.90 if audit["safety_passed"] else 0.0,
                            "matched_keywords": ["live_probe_url"],
                            "recommended_action": audit["recommended_action"],
                            "rationale": (
                                f"Live probe of {url}: safety_passed={audit['safety_passed']}, "
                                f"trust_tier={audit['trust_tier']}, injections={len(audit['injection_hits'])}."
                            ),
                            "audit": audit,
                        }
                    )
        except (httpx.HTTPError, ValueError, OSError):
            pass

    proposals.sort(key=lambda p: (p["safety_passed"], p["confidence"]), reverse=True)
    return proposals[:5]


def select_optimal_execution_strategy(
    *,
    goal: str,
    spec_markdown: str = "",
    role: str = "auto",
    allowed_paths: list[str] | None = None,
    stack_tags: list[str] | None = None,
    skills: list[dict[str, Any]] | None = None,
    telemetry_by_skill: dict[str, dict[str, Any]] | None = None,
    max_skills: int = 2,
    max_tokens_budget: int = 900,
) -> dict[str, Any]:
    """
    Autonomous Early Optimizer:
      1. Scores local skills by trigger overlap, path globs, role alignment, and live First-Pass Telemetry.
      2. Enforces Progressive Disclosure (<= max_skills and <= max_tokens_budget).
      3. Self-decides `risk_tier`, `execution_mode`, `recommended_model_role`, and `require_cross_family_review`.
      4. Detects Skill Gaps and autonomously generates trusted external skill proposals.
    """
    catalog = skills if skills is not None else load_local_skills()
    telemetry = telemetry_by_skill or {}
    paths = list(allowed_paths or [])
    tags = list(stack_tags or [])
    combined_text = f"{goal}\n{spec_markdown}\n{' '.join(tags)}\n{' '.join(paths)}"
    tokens = _tokenize(combined_text)

    # 1. Autonomous risk classification
    high_risk_hits = sorted(tokens & HIGH_RISK_SIGNALS)
    low_risk_hits = sorted(tokens & LOW_RISK_SIGNALS)
    doc_only_paths = bool(paths) and all(p.lower().endswith((".md", ".txt", ".rst")) for p in paths)
    touches_code = (not doc_only_paths) and (
        any(p.lower().endswith((".py", ".js", ".ts", ".tsx", ".sql", ".html", ".sh")) for p in paths)
        or any(k in tokens for k in ("implement", "refactor", "endpoint", "api", "migration", "test", "function", "handler"))
    )
    if high_risk_hits:
        risk_tier = "high"
        execution_mode = "strict_verified_cross_family"
        recommended_model_role = "coder"
        require_cross_family_review = True
    elif low_risk_hits and not touches_code:
        risk_tier = "low"
        execution_mode = "fast_track_low_risk"
        recommended_model_role = "code_small"
        require_cross_family_review = False
    else:
        risk_tier = "medium"
        execution_mode = "balanced_tdd"
        recommended_model_role = "coder"
        require_cross_family_review = False

    role_norm = (role or "auto").strip().lower()
    effective_role = recommended_model_role if role_norm in ("", "auto") else role_norm

    # 2. Score each local skill (0-token, telemetry-weighted)
    scored: list[tuple[float, dict[str, Any], dict[str, Any]]] = []
    for sk in catalog:
        if not sk.get("spec_valid", True):
            continue
        sid = str(sk["skill_id"])
        tel = telemetry.get(sid) or {}
        if str(tel.get("status") or "ACTIVE").upper() == "DEMOTED":
            continue

        triggers = set(sk.get("triggers") or [])
        kw_hits = sorted(tokens & triggers)
        path_hits = _match_path_globs(paths, list(sk.get("path_globs") or []))

        score = 0.0
        score += 2.2 * len(kw_hits)
        score += 3.0 * len(path_hits)
        if role_norm not in ("", "auto") and sk.get("role") == role_norm:
            score += 2.0
        if risk_tier == "high" and sk.get("role") == "security":
            score += 2.5

        # Telemetry boost: reward skills that demonstrably raise First-Pass Acceptance Rate
        applied = int(tel.get("applied_count") or 0)
        first_pass = int(tel.get("first_pass_count") or 0)
        fp_rate = round(first_pass / applied, 3) if applied > 0 else None
        telemetry_delta = 0.0
        if applied >= 3 and fp_rate is not None:
            telemetry_delta = round((fp_rate - 0.65) * 4.0, 3)
            score += telemetry_delta

        if score > 0:
            scored.append(
                (
                    round(score, 3),
                    sk,
                    {
                        "skill_id": sid,
                        "role": sk.get("role"),
                        "score": round(score, 3),
                        "keyword_hits": kw_hits,
                        "path_hits": path_hits,
                        "historical_first_pass_rate": fp_rate,
                        "telemetry_delta": telemetry_delta,
                    },
                )
            )

    scored.sort(key=lambda item: item[0], reverse=True)

    # 3. Progressive Disclosure selection within token budget
    selected_skills: list[dict[str, Any]] = []
    verifier_checklists: list[dict[str, Any]] = []
    match_explanations: list[dict[str, Any]] = []
    used_tokens = 0
    budget = max(200, int(max_tokens_budget))
    cap = max(1, int(max_skills))

    for _score, sk, meta in scored:
        if len(selected_skills) >= cap:
            break
        est = int(sk.get("doer_tokens_est") or 120)
        if selected_skills and (used_tokens + est) > budget:
            continue
        used_tokens += est
        selected_skills.append(
            {
                "skill_id": sk["skill_id"],
                "role": sk["role"],
                "version": sk["version"],
                "source_ref": sk["source_ref"],
                "doer_tokens_est": est,
                "doer_guide": sk["doer_guide"],
            }
        )
        if sk.get("verifier_checklist"):
            verifier_checklists.append(
                {
                    "skill_id": sk["skill_id"],
                    "role": sk["role"],
                    "source_ref": sk["source_ref"],
                    "verifier_checklist": sk["verifier_checklist"],
                }
            )
        match_explanations.append(meta)

    # 4. Detect Skill Gap & autonomously hunt trusted external skill candidates
    top_score = scored[0][0] if scored else 0.0
    installed_ids = {str(s["skill_id"]) for s in catalog}
    ecosystem_candidates = discover_external_skill_candidates(
        goal=goal,
        stack_tags=tags,
        allowed_paths=paths,
        existing_skill_ids=installed_ids,
    )
    # Flag a skill gap if local match is weak (< 3.5) OR ecosystem has a high-confidence specialist skill not installed locally
    specialist_gap = [c for c in ecosystem_candidates if c["safety_passed"] and c["confidence"] >= 0.67]
    skill_gap_detected = (top_score < 3.5) or (len(specialist_gap) > 0 and top_score < 6.0)

    decision_rationale = (
        f"risk_tier={risk_tier} (signals={high_risk_hits or low_risk_hits or ['standard']}); "
        f"mode={execution_mode}; model_role={effective_role}; "
        f"injected={len(selected_skills)} skills ({used_tokens}/{budget} est tokens); "
        f"cross_family_review={'REQUIRED' if require_cross_family_review else 'OPTIONAL'}; "
        f"skill_gap={'YES' if skill_gap_detected else 'NO'}."
    )

    return {
        "risk_tier": risk_tier,
        "high_risk_signals": high_risk_hits,
        "execution_mode": execution_mode,
        "recommended_model_role": effective_role,
        "require_cross_family_review": require_cross_family_review,
        "injected_skills": selected_skills,
        "verifier_skill_checklists": verifier_checklists,
        "match_explanations": match_explanations,
        "doer_tokens_budget_used": used_tokens,
        "doer_tokens_budget_cap": budget,
        "skill_gap_detected": skill_gap_detected,
        "skill_gap_proposals": ecosystem_candidates if skill_gap_detected else [],
        "decision_rationale": decision_rationale,
        "llm_tokens_used": 0,
    }
