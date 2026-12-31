"""ADLC 3.1 Phase 0 Discovery & Domain Knowledge Squad.

Closes the pre-engineering product gap by enforcing structured Market & Competitor
Benchmarking, Domain Knowledge & Open-Source License Harvesting, and NĐ 13/2023/NĐ-CP
biometric/privacy safeguards BEFORE engineering DAGs are planned.

Design invariants:
  - License compliance & NĐ 13 biometric checks are 100% deterministic (0 tokens, fail-closed).
  - Optional LLM synthesis routes through CLIProxyAPI MaaS Gateway with thinking-safe
    max_tokens (>= 1500 for Planner/SecOps) so reasoning models never truncate content.
  - Hotfix runs (route_mode="hotfix") automatically shortcut Phase 0 at 0 tokens.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

APPROVED_PERMISSIVE_LICENSES: frozenset[str] = frozenset(
    {
        "mit",
        "apache-2.0",
        "apache 2.0",
        "bsd-2-clause",
        "bsd-3-clause",
        "isc",
        "cc0-1.0",
        "cc0",
        "cc-by-4.0",
        "unlicense",
        "public domain",
    }
)

ATTRIBUTION_NOTICE_LICENSES: frozenset[str] = frozenset(
    {
        "arphic public license",
        "arphic",
        "cc-by-sa-4.0",
        "cc-by-sa",
        "lgpl-3.0",
        "mpl-2.0",
    }
)

BLOCKED_LICENSES: frozenset[str] = frozenset(
    {
        "gpl-2.0",
        "gpl-3.0",
        "agpl-3.0",
        "proprietary",
        "all rights reserved",
        "unknown",
        "",
    }
)


def classify_dataset_license(license_id: str) -> dict[str, Any]:
    """Deterministically classify an external dataset/library license (0 tokens)."""
    norm = (license_id or "").strip().lower()
    if norm in APPROVED_PERMISSIVE_LICENSES:
        return {
            "license": license_id or "UNKNOWN",
            "verdict": "APPROVED",
            "requires_notice_file": False,
            "blocks_release": False,
            "guidance": "Permissive OSS license; record attribution in THIRD_PARTY_LICENSES.md.",
        }
    if norm in ATTRIBUTION_NOTICE_LICENSES:
        return {
            "license": license_id,
            "verdict": "APPROVED_WITH_ATTRIBUTION",
            "requires_notice_file": True,
            "blocks_release": False,
            "guidance": (
                "Permitted with mandatory license/attribution notice file and separation from "
                "proprietary business logic."
            ),
        }
    if norm in BLOCKED_LICENSES or "gpl" in norm or "proprietary" in norm:
        return {
            "license": license_id or "UNKNOWN",
            "verdict": "BLOCKED_LICENSE_REVIEW",
            "requires_notice_file": True,
            "blocks_release": True,
            "guidance": (
                "Copyleft, proprietary, or unknown license — blocked by Phase 0 gate. "
                "Requires Tier 3 Legal/HITL approval or replacement with MIT/Apache-2.0 source."
            ),
        }
    return {
        "license": license_id,
        "verdict": "BLOCKED_LICENSE_REVIEW",
        "requires_notice_file": True,
        "blocks_release": True,
        "guidance": "Unrecognized license string — requires Tier 3 Legal/HITL verification.",
    }


def audit_nd13_privacy_safeguards(privacy_profile: dict[str, Any]) -> dict[str, Any]:
    """Deterministic NĐ 13/2023/NĐ-CP check for biometric/voice & cross-border AI flows."""
    has_voice = bool(privacy_profile.get("has_voice_biometrics", False))
    cross_border = bool(privacy_profile.get("cross_border_ai_transfer", False))
    consent_required = bool(privacy_profile.get("consent_required", False))
    retention = str(privacy_profile.get("retention_policy", "")).strip().lower()
    stores_raw_audio = bool(privacy_profile.get("stores_raw_audio", False))
    pii_redaction = bool(privacy_profile.get("pii_redaction_enabled", True))

    violations: list[str] = []
    warnings: list[str] = []

    if has_voice and stores_raw_audio:
        violations.append(
            "ND13_BIOMETRIC_RAW_AUDIO_BLOCKED: Raw voice audio storage is prohibited by default; "
            "switch to ephemeral_no_raw_storage (in-browser ASR or in-RAM score-only processing)."
        )
    if has_voice and retention != "ephemeral_no_raw_storage":
        violations.append(
            "ND13_RETENTION_POLICY_REQUIRED: Voice/biometric features must set "
            "retention_policy='ephemeral_no_raw_storage'."
        )
    if (has_voice or cross_border) and not consent_required:
        violations.append(
            "ND13_EXPLICIT_CONSENT_REQUIRED: Biometric or cross-border AI grading requires explicit user consent."
        )
    if cross_border and not pii_redaction:
        violations.append(
            "ND13_CROSS_BORDER_PII_REDACTION: Must enable 0-token PII redaction before external AI egress."
        )
    if cross_border:
        warnings.append("Document DPIA/TIA cross-border AI data flow map in Phase 0 artifacts.")

    return {
        "passed": len(violations) == 0,
        "violations": violations,
        "warnings": warnings,
    }


def evaluate_competitor_benchmark(
    *,
    project_id: str,
    product_idea: str,
    target_audience: str,
    competitors: list[dict[str, Any]],
    proposed_usps: list[str],
    use_llm: bool = False,
    maas_gateway: Any | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Validate and optionally enrich a Market & Competitor Benchmark (00_COMPETITOR_BENCHMARK)."""
    issues: list[str] = []
    if len(product_idea.strip()) < 15:
        issues.append("product_idea is too brief (<15 chars); specify target problem and outcome.")
    if len(competitors) < 2:
        issues.append("At least 2 real competitors are required for a valid market benchmark.")
    if len(proposed_usps) < 1:
        issues.append("Provide at least 1 concrete USP differentiating from incumbents.")

    valid_competitors: list[dict[str, Any]] = []
    for comp in competitors:
        name = str(comp.get("name", "")).strip()
        pains = comp.get("pain_points") or []
        if not name:
            issues.append("Competitor entry missing 'name'.")
            continue
        if not pains:
            issues.append(f"Competitor '{name}' missing documented user pain_points.")
        valid_competitors.append(
            {
                "name": name,
                "pricing": str(comp.get("pricing", "unspecified")),
                "strengths": list(comp.get("strengths") or []),
                "pain_points": list(pains),
            }
        )

    score = 100.0 - (20.0 * len(issues))
    score = max(0.0, round(score, 2))
    status = "PASSED" if not issues else "NEEDS_REVISION"

    llm_synthesis: dict[str, Any] | None = None
    if use_llm and maas_gateway is not None and valid_competitors:
        comp_summary = "\n".join(
            f"- {c['name']} ({c['pricing']}): strengths={c['strengths'][:3]}; pains={c['pain_points'][:3]}"
            for c in valid_competitors[:8]
        )
        res = maas_gateway.complete_sync(
            role="planner",
            system_prompt=(
                "You are ADLC Phase 0 Market Strategist. Synthesize concise, evidence-grounded "
                "positioning gaps and top 3 MVP non-negotiables in Vietnamese (<= 6 bullet points)."
            ),
            user_prompt=(
                f"Project: {project_id}\nIdea: {product_idea}\nAudience: {target_audience}\n"
                f"Competitors:\n{comp_summary}\nProposed USPs: {proposed_usps}"
            ),
            max_tokens=1500,
            run_id=run_id,
            channel="discovery_market",
        )
        llm_synthesis = {
            "model_id": res.get("model_id"),
            "mode": res.get("mode"),
            "tokens_in": res.get("tokens_in", 0),
            "tokens_out": res.get("tokens_out", 0),
            "cost_usd": res.get("cost_usd", 0.0),
            "content": res.get("content", ""),
        }

    md_lines = [
        f"# 00_COMPETITOR_BENCHMARK — {project_id}",
        f"- **Product Idea:** {product_idea}",
        f"- **Target Audience:** {target_audience}",
        f"- **Status:** {status} (Score: {score}/100)",
        "",
        "## Competitor Matrix",
        "| Competitor | Pricing | Strengths | Key Pain Points |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for c in valid_competitors:
        md_lines.append(
            f"| {c['name']} | {c['pricing']} | {', '.join(c['strengths'])} | {', '.join(c['pain_points'])} |"
        )
    md_lines.append("")
    md_lines.append("## Differentiating USPs")
    for usp in proposed_usps:
        md_lines.append(f"- {usp}")
    if llm_synthesis and llm_synthesis.get("content"):
        md_lines.extend(["", "## Planner Strategic Synthesis", llm_synthesis["content"]])

    markdown = "\n".join(md_lines)
    digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "project_id": project_id,
        "artifact_kind": "00_COMPETITOR_BENCHMARK",
        "status": status,
        "readiness_score": score,
        "issues": issues,
        "competitor_count": len(valid_competitors),
        "content_sha256": digest,
        "markdown": markdown,
        "llm_synthesis": llm_synthesis,
        "payload": {
            "product_idea": product_idea,
            "target_audience": target_audience,
            "competitors": valid_competitors,
            "proposed_usps": proposed_usps,
        },
    }


def evaluate_knowledge_pack(
    *,
    project_id: str,
    domain_name: str,
    official_standards: list[dict[str, Any]],
    datasets: list[dict[str, Any]],
    scoring_rubrics: list[str],
    privacy_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically validate Domain Knowledge Pack, OSS licenses & NĐ 13 compliance (0 tokens)."""
    issues: list[str] = []
    license_audits: list[dict[str, Any]] = []
    requires_notice_sources: list[str] = []
    blocked_sources: list[str] = []

    if not official_standards:
        issues.append("At least 1 official domain standard/specification is required.")
    if not datasets:
        issues.append("At least 1 verified dataset or knowledge source is required.")
    if not scoring_rubrics:
        issues.append("Define at least 1 deterministic/rubric evaluation criterion.")

    for ds in datasets:
        name = str(ds.get("name", "unnamed_dataset")).strip()
        lic = str(ds.get("license", ""))
        audit = classify_dataset_license(lic)
        entry = {"name": name, "url": str(ds.get("url", "")), **audit}
        license_audits.append(entry)
        if audit["requires_notice_file"]:
            requires_notice_sources.append(f"{name} ({lic})")
        if audit["blocks_release"]:
            blocked_sources.append(f"{name} ({lic or 'UNKNOWN'})")
            issues.append(f"LICENSE_BLOCKED: '{name}' uses '{lic or 'UNKNOWN'}' — {audit['guidance']}")

    nd13 = audit_nd13_privacy_safeguards(privacy_profile or {})
    if not nd13["passed"]:
        issues.extend(nd13["violations"])

    blocked = bool(blocked_sources) or not nd13["passed"]
    status = "BLOCKED" if blocked else ("PASSED" if not issues else "NEEDS_REVISION")
    score = 0.0 if blocked else max(0.0, round(100.0 - 20.0 * len(issues), 2))

    md_lines = [
        f"# 01_DOMAIN_KNOWLEDGE_PACK — {project_id} ({domain_name})",
        f"- **Status:** {status} (Score: {score}/100)",
        "",
        "## Verified Datasets & License Ledger",
        "| Dataset | License | Verdict | Attribution Notice Required |",
        "| :--- | :--- | :--- | :---: |",
    ]
    for la in license_audits:
        md_lines.append(
            f"| {la['name']} | {la['license']} | {la['verdict']} | {'YES' if la['requires_notice_file'] else 'No'} |"
        )
    md_lines.extend(["", "## Official Domain Standards"])
    for st in official_standards:
        md_lines.append(f"- **{st.get('name', 'Standard')}**: {st.get('summary', '')}")
    md_lines.extend(["", "## Evaluation & Scoring Rubrics"])
    for rub in scoring_rubrics:
        md_lines.append(f"- {rub}")
    if nd13["violations"]:
        md_lines.extend(["", "## NĐ 13/2023/NĐ-CP Violations"])
        for v in nd13["violations"]:
            md_lines.append(f"- {v}")

    markdown = "\n".join(md_lines)
    digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "project_id": project_id,
        "artifact_kind": "01_DOMAIN_KNOWLEDGE_PACK",
        "status": status,
        "readiness_score": score,
        "issues": issues,
        "license_audits": license_audits,
        "requires_notice_sources": requires_notice_sources,
        "blocked_sources": blocked_sources,
        "nd13_audit": nd13,
        "content_sha256": digest,
        "markdown": markdown,
        "payload": {
            "domain_name": domain_name,
            "official_standards": official_standards,
            "datasets": datasets,
            "scoring_rubrics": scoring_rubrics,
            "privacy_profile": privacy_profile or {},
        },
    }


def build_discovery_brief(
    *,
    project_id: str,
    artifacts_by_kind: dict[str, dict[str, Any]],
    milestones: list[str],
    use_llm: bool = False,
    maas_gateway: Any | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Synthesize Phase 0 Discovery Gate verdict (02_DISCOVERY_BRIEF) from stored artifacts."""
    bench = artifacts_by_kind.get("00_COMPETITOR_BENCHMARK")
    kpack = artifacts_by_kind.get("01_DOMAIN_KNOWLEDGE_PACK")

    missing: list[str] = []
    blockers: list[str] = []
    if not bench:
        missing.append("00_COMPETITOR_BENCHMARK")
    elif bench.get("status") != "PASSED":
        blockers.append(f"00_COMPETITOR_BENCHMARK status={bench.get('status')}")

    if not kpack:
        missing.append("01_DOMAIN_KNOWLEDGE_PACK")
    elif kpack.get("status") != "PASSED":
        blockers.append(f"01_DOMAIN_KNOWLEDGE_PACK status={kpack.get('status')}")

    if not milestones:
        blockers.append("At least 1 delivery milestone is required in Discovery Brief.")

    bench_score = float(bench.get("readiness_score", 0.0)) if bench else 0.0
    kpack_score = float(kpack.get("readiness_score", 0.0)) if kpack else 0.0
    readiness = round((bench_score + kpack_score) / 2.0, 2)
    gate_passed = not missing and not blockers and readiness >= 80.0
    status = "PASSED" if gate_passed else "BLOCKED"

    llm_arbitration: dict[str, Any] | None = None
    if use_llm and gate_passed and maas_gateway is not None:
        res = maas_gateway.complete_sync(
            role="arbitrator",
            system_prompt=(
                "You are ADLC Phase 0 Arbitrator. Summarize 3 concise execution guardrails in Vietnamese "
                "connecting Market Benchmark + Domain Knowledge Pack to the milestones."
            ),
            user_prompt=(
                f"Project: {project_id}\nMilestones: {json.dumps(milestones, ensure_ascii=False)}\n"
                f"Benchmark Score: {bench_score}\nKnowledge Pack Score: {kpack_score}"
            ),
            max_tokens=900,
            run_id=run_id,
            channel="discovery_brief",
        )
        llm_arbitration = {
            "model_id": res.get("model_id"),
            "mode": res.get("mode"),
            "tokens_in": res.get("tokens_in", 0),
            "tokens_out": res.get("tokens_out", 0),
            "cost_usd": res.get("cost_usd", 0.0),
            "content": res.get("content", ""),
        }

    md_lines = [
        f"# 02_DISCOVERY_BRIEF — {project_id}",
        f"- **Phase 0 Gate:** {'PASSED' if gate_passed else 'BLOCKED'} (Readiness: {readiness}/100)",
        f"- **Missing Artifacts:** {', '.join(missing) if missing else 'None'}",
        f"- **Blockers:** {', '.join(blockers) if blockers else 'None'}",
        "",
        "## Milestones",
        *[f"- {m}" for m in milestones],
    ]
    if llm_arbitration and llm_arbitration.get("content"):
        md_lines.extend(["", "## Arbitrator Execution Guardrails", llm_arbitration["content"]])

    markdown = "\n".join(md_lines)
    digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return {
        "project_id": project_id,
        "artifact_kind": "02_DISCOVERY_BRIEF",
        "gate_passed": gate_passed,
        "status": status,
        "readiness_score": readiness,
        "missing_artifacts": missing,
        "blockers": blockers,
        "content_sha256": digest,
        "markdown": markdown,
        "llm_arbitration": llm_arbitration,
        "payload": {"milestones": milestones, "missing": missing, "blockers": blockers},
    }


def check_phase0_gate(
    *,
    route_mode: str,
    artifacts_by_kind: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Determine if a project may enter Phase 1 DAG planning (hotfix bypasses at 0 tokens)."""
    if route_mode.strip().lower() == "hotfix":
        return {
            "allowed": True,
            "bypassed": True,
            "reason": "hotfix_shortcut_phase0_bypass",
        }
    brief = artifacts_by_kind.get("02_DISCOVERY_BRIEF")
    if brief and brief.get("status") == "PASSED":
        return {
            "allowed": True,
            "bypassed": False,
            "reason": "phase0_discovery_brief_passed",
            "readiness_score": float(brief.get("readiness_score", 100.0)),
        }
    return {
        "allowed": False,
        "bypassed": False,
        "reason": "phase0_discovery_required",
        "present_artifacts": sorted(artifacts_by_kind.keys()),
    }
