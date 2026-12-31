"""ADLC 3.2 — Pluggable Runner Protocol: Pure Control Plane Work Order Broker & Independent Verifier.

Architectural Boundary (Zero-Overlap):
  - ADLC Brain (this module) NEVER runs a coding-agent ReAct loop or directly edits project repos.
  - Instead, it issues typed Work Orders (enriched with live CLIProxy model selection, Top-K Gotchas,
    and active 0-token crystallized rules), leases them to external pluggable Runners (CLIProxy Runner,
    Claude Code CLI, Codex CLI, OpenCode, Aider, Agy Worker), and independently verifies every submission
    before locking a HITL approval gate bound to `diff_sha256`.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Any

from app.maas_router import infer_model_family
from app.rule_crystallizer import evaluate_static_rule

VALID_WORK_ORDER_STATUSES = (
    "QUEUED",
    "LEASED",
    "SUBMITTED",
    "WAITING_HITL",
    "APPROVED",
    "REJECTED",
    "ESCALATED",
)

DEFAULT_FORBIDDEN_PATH_PATTERNS = (
    re.compile(r"(^|/)\.env($|\.)", re.IGNORECASE),
    re.compile(r"(^|/)\.github/workflows/", re.IGNORECASE),
    re.compile(r"\.(pem|key|p12|pfx|jks)$", re.IGNORECASE),
    re.compile(r"(^|/)id_(rsa|ed25519|ecdsa)$", re.IGNORECASE),
    re.compile(r"(^|/)secrets?/", re.IGNORECASE),
)

SECRET_CONTENT_PATTERNS = (
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
)


def _normalize_rel_path(path_str: str) -> str:
    cleaned = (path_str or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def validate_submission_scope(
    changed_files: list[str],
    allowed_paths: list[str] | None = None,
    *,
    allow_privileged_paths: bool = False,
) -> dict[str, Any]:
    """0-token deterministic guard blocking path traversal, forbidden security paths, and out-of-scope edits."""
    violations: list[dict[str, str]] = []
    norm_allowed = [_normalize_rel_path(p).rstrip("/") for p in (allowed_paths or []) if (p or "").strip()]

    for raw in changed_files:
        norm = _normalize_rel_path(raw)
        if not norm:
            continue
        posix = PurePosixPath(norm)
        if norm.startswith("/") or ".." in posix.parts:
            violations.append(
                {
                    "path": raw,
                    "code": "PATH_TRAVERSAL",
                    "reason": f"Path '{raw}' escapes workspace root.",
                }
            )
            continue

        if not allow_privileged_paths:
            for pat in DEFAULT_FORBIDDEN_PATH_PATTERNS:
                if pat.search(norm):
                    violations.append(
                        {
                            "path": norm,
                            "code": "FORBIDDEN_PRIVILEGED_PATH",
                            "reason": f"Path '{norm}' matches protected security pattern '{pat.pattern}'.",
                        }
                    )
                    break

        if norm_allowed:
            in_scope = any(norm == pref or norm.startswith(f"{pref}/") for pref in norm_allowed)
            if not in_scope:
                violations.append(
                    {
                        "path": norm,
                        "code": "OUT_OF_ALLOWED_SCOPE",
                        "reason": f"Path '{norm}' is outside allowed_paths={norm_allowed}.",
                    }
                )

    return {
        "passed": len(violations) == 0,
        "checked_files_count": len(changed_files),
        "violations": violations,
    }


def scan_snapshot_for_secrets(files_snapshot: dict[str, str]) -> list[dict[str, str]]:
    """0-token static check ensuring Runners never commit raw private keys or tokens."""
    findings: list[dict[str, str]] = []
    for fpath, content in (files_snapshot or {}).items():
        text = content or ""
        for label, pat in SECRET_CONTENT_PATTERNS:
            if pat.search(text):
                findings.append(
                    {
                        "path": fpath,
                        "code": "HARDCODED_SECRET_DETECTED",
                        "pattern": label,
                    }
                )
    return findings


def compute_submission_diff_sha256(
    *,
    files_snapshot: dict[str, str] | None = None,
    git_diff: str = "",
    changed_files: list[str] | None = None,
    commit_sha: str = "",
) -> str:
    """Compute canonical SHA-256 over Runner deliverables to bind HITL approval against TOCTOU tampering."""
    payload = {
        "commit_sha": (commit_sha or "").strip(),
        "changed_files": sorted(_normalize_rel_path(p) for p in (changed_files or []) if (p or "").strip()),
        "git_diff": git_diff or "",
        "files_snapshot": {
            _normalize_rel_path(k): v
            for k, v in sorted((files_snapshot or {}).items(), key=lambda kv: _normalize_rel_path(kv[0]))
        },
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def evaluate_crystallized_rules_on_snapshot(
    files_snapshot: dict[str, str],
    active_rules: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run 0-token ACTIVE/SHADOW crystallized rules from ADLC memory against submitted files."""
    blocking_hits: list[dict[str, Any]] = []
    shadow_hits: list[dict[str, Any]] = []

    for rule in active_rules or []:
        engine = str(rule.get("engine") or "").strip().upper()
        status = str(rule.get("status") or "").strip().upper()
        if status not in ("ACTIVE", "SHADOW"):
            continue
        if engine not in ("REGEX_GUARD", "PYTHON_AST_GUARD", "SEMGREP_YAML"):
            continue
        payload = str(rule.get("rule_payload") or "")
        rule_id = str(rule.get("rule_id") or "unknown")
        for fpath, content in (files_snapshot or {}).items():
            if evaluate_static_rule(engine, payload, content or ""):
                hit = {"rule_id": rule_id, "engine": engine, "status": status, "path": fpath}
                if status == "ACTIVE":
                    blocking_hits.append(hit)
                else:
                    shadow_hits.append(hit)

    return {
        "passed": len(blocking_hits) == 0,
        "rules_checked": len(active_rules or []),
        "blocking_hits": blocking_hits,
        "shadow_hits": shadow_hits,
        "llm_tokens_used": 0,
    }


def build_work_order_context_pack(
    *,
    goal: str,
    spec_markdown: str,
    gotchas: list[dict[str, Any]],
    active_rules: list[dict[str, Any]],
    previous_failure_feedback: str = "",
    injected_skills: list[dict[str, Any]] | None = None,
    verifier_skill_checklists: list[dict[str, Any]] | None = None,
    execution_strategy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build compact, actionable context pack attached to a Work Order when leased by a Runner."""
    return {
        "goal": goal,
        "spec_markdown": spec_markdown,
        "execution_strategy": execution_strategy or {},
        "injected_skills": list(injected_skills or []),
        "verifier_skill_checklists": list(verifier_skill_checklists or []),
        "injected_gotchas": [
            {
                "gotcha_id": g.get("gotcha_id"),
                "title": g.get("title"),
                "severity": g.get("severity"),
                "tier": g.get("tier"),
                "content": g.get("content"),
            }
            for g in (gotchas or [])
        ],
        "active_rules_summary": [
            {
                "rule_id": r.get("rule_id"),
                "engine": r.get("engine"),
                "status": r.get("status"),
                "rule_payload": r.get("rule_payload"),
            }
            for r in (active_rules or [])
            if str(r.get("status") or "").upper() in ("ACTIVE", "SHADOW")
        ],
        "previous_failure_feedback": previous_failure_feedback,
    }


def run_independent_work_order_verification(
    *,
    work_order: dict[str, Any],
    submission: dict[str, Any],
    active_rules: list[dict[str, Any]],
    maas_gateway: Any | None = None,
    sandbox_runner: Any | None = None,
    enable_cross_family_review: bool = False,
    run_sandbox_verify: bool = False,
) -> dict[str, Any]:
    """
    Independent ADLC Brain Verification Gate — NEVER trusts the Runner blindly.

    Checks in deterministic order (0-token first, cross-family LLM last):
      1. Model provenance check (model_used matches assigned_model)
      2. Scope & privileged-path check (allowed_paths + forbidden patterns)
      3. Hardcoded secret scan on submitted snapshot
      4. 0-token crystallized rules check (ACTIVE blocks, SHADOW advises)
      5. Verification status check (runner verify_exit_code == 0, plus optional independent sandbox rerun)
      6. Optional Cross-Family Independent Review via CLIProxyAPI using `reviewer_model` (different family!)
    """
    assigned_model = str(work_order.get("assigned_model") or "")
    assigned_family = str(work_order.get("assigned_family") or infer_model_family(assigned_model))
    reviewer_model = str(work_order.get("reviewer_model") or "")
    reviewer_family = str(work_order.get("reviewer_family") or infer_model_family(reviewer_model))

    model_used = str(submission.get("model_used") or "").strip()
    changed_files = list(submission.get("changed_files") or [])
    files_snapshot = dict(submission.get("files_snapshot") or {})
    git_diff = str(submission.get("git_diff") or "")
    commit_sha = str(submission.get("commit_sha") or "")
    verify_exit_code = submission.get("verify_exit_code")

    computed_diff_sha256 = compute_submission_diff_sha256(
        files_snapshot=files_snapshot,
        git_diff=git_diff,
        changed_files=changed_files,
        commit_sha=commit_sha,
    )
    reported_sha = str(submission.get("diff_sha256") or "").strip()
    sha_matches_reported = (not reported_sha) or (reported_sha == computed_diff_sha256)

    reasons: list[str] = []

    # 1. Model provenance check
    model_ok = (not assigned_model) or (model_used == assigned_model)
    if not model_ok:
        reasons.append(f"MODEL_MISMATCH: runner used '{model_used}', expected assigned_model='{assigned_model}'.")

    # 2. Scope & forbidden paths
    scope_res = validate_submission_scope(
        changed_files=changed_files,
        allowed_paths=list(work_order.get("allowed_paths") or []),
        allow_privileged_paths=bool(work_order.get("allow_privileged_paths", False)),
    )
    if not scope_res["passed"]:
        for v in scope_res["violations"]:
            reasons.append(f"{v['code']}: {v['reason']}")

    # 3. Secret scan
    secret_hits = scan_snapshot_for_secrets(files_snapshot)
    if secret_hits:
        for h in secret_hits:
            reasons.append(f"{h['code']}: {h['pattern']} in {h['path']}")

    # 4. 0-token crystallized rules
    rules_res = evaluate_crystallized_rules_on_snapshot(files_snapshot, active_rules)
    if not rules_res["passed"]:
        for h in rules_res["blocking_hits"]:
            reasons.append(f"CRYSTALLIZED_RULE_BLOCKED: {h['rule_id']} ({h['engine']}) hit in {h['path']}")

    # 5. Deterministic verification status + optional independent sandbox rerun
    verify_cmds = list(work_order.get("verify_commands") or [])
    runner_verify_ok = True
    if verify_cmds and verify_exit_code is not None and int(verify_exit_code) != 0:
        runner_verify_ok = False
        reasons.append(f"RUNNER_VERIFY_FAILED: verify_exit_code={verify_exit_code}")

    sandbox_res: dict[str, Any] | None = None
    if run_sandbox_verify and sandbox_runner is not None and files_snapshot and verify_cmds and not reasons:
        run_id = str(work_order.get("run_id") or work_order.get("order_id") or "wo-verify")
        sandbox_runner.prepare_workspace_files(run_id, files_snapshot)
        first_cmd = verify_cmds[0] if isinstance(verify_cmds[0], list) else ["sh", "-c", str(verify_cmds[0])]
        sbx = sandbox_runner.run_command(
            run_id=run_id,
            command=first_cmd,
            workspace_mode="ro",
            actor="adlc_independent_verifier",
            use_none_network=True,
        )
        sandbox_res = sbx.model_dump() if hasattr(sbx, "model_dump") else dict(sbx)
        if int(sandbox_res.get("exit_code", 1)) != 0:
            reasons.append(f"INDEPENDENT_SANDBOX_FAILED: exit_code={sandbox_res.get('exit_code')}")

    # 6. Cross-Family Independent Review (only runs if deterministic gates passed!)
    ctx_pack = work_order.get("context_pack") or {}
    strategy_meta = ctx_pack.get("execution_strategy") if isinstance(ctx_pack, dict) else {}
    strategy_requires_review = bool((strategy_meta or {}).get("require_cross_family_review", False))
    verifier_checklists = list(ctx_pack.get("verifier_skill_checklists") or []) if isinstance(ctx_pack, dict) else []
    applied_verifier_skill_ids = [str(c.get("skill_id")) for c in verifier_checklists if c.get("skill_id")]

    should_run_review = bool(enable_cross_family_review or strategy_requires_review)
    cross_family_review: dict[str, Any] = {
        "executed": False,
        "approved": True,
        "enforced_by_strategy": strategy_requires_review,
        "applied_verifier_skills": applied_verifier_skill_ids,
        "reviewer_model": reviewer_model,
        "reviewer_family": reviewer_family,
        "anti_bias_distinct_family": assigned_family != reviewer_family,
        "findings": [],
        "tokens_in": 0,
        "tokens_out": 0,
        "cost_usd": 0.0,
    }
    if should_run_review and maas_gateway is not None and not reasons:
        checklist_block = ""
        if verifier_checklists:
            parts = [
                f"[{c.get('skill_id')} | {c.get('role')}]\n{c.get('verifier_checklist', '')}"
                for c in verifier_checklists
            ]
            checklist_block = "\n\nRole Verifier Checklists (apply strictly, evidence-only):\n" + "\n\n".join(parts)

        review_sys = (
            "You are ADLC Independent Cross-Family Code Reviewer. "
            "Inspect the candidate git diff & summary against the goal and the attached Role Verifier Checklists. "
            "Reply ONLY with strict JSON: "
            '{"approved": true|false, "summary": "...", "findings": ["..."]}. '
            "Approve unless there is a concrete, evidence-backed bug, trust-boundary security flaw, or unmet goal requirement."
            + checklist_block
        )
        diff_excerpt = (git_diff or json.dumps(files_snapshot, ensure_ascii=False))[:24000]
        review_usr = (
            f"Goal: {work_order.get('goal', '')}\n"
            f"Changed files: {changed_files}\n"
            f"Runner summary: {submission.get('runner_summary', '')}\n"
            f"Diff / Snapshot excerpt:\n<RUNNER_SUBMISSION_DATA>\n{diff_excerpt}\n</RUNNER_SUBMISSION_DATA>"
        )
        llm_res = maas_gateway.complete_sync(
            role="secops",
            system_prompt=review_sys,
            user_prompt=review_usr,
            max_tokens=900,
            temperature=0.1,
            run_id=str(work_order.get("run_id") or work_order.get("order_id")),
            channel="independent_reviewer",
            model_override=reviewer_model or None,
        )
        raw_content = str(llm_res.get("content") or "")
        approved_flag = True
        findings_list: list[str] = []
        review_summary = raw_content[:300]
        try:
            m = re.search(r"\{.*\}", raw_content, re.DOTALL)
            if m:
                parsed = json.loads(m.group(0))
                if isinstance(parsed, dict) and "approved" in parsed:
                    approved_flag = bool(parsed["approved"])
                    findings_list = [str(x) for x in (parsed.get("findings") or [])]
                    review_summary = str(parsed.get("summary") or review_summary)
        except (ValueError, TypeError):
            pass

        cross_family_review = {
            "executed": True,
            "approved": approved_flag,
            "enforced_by_strategy": strategy_requires_review,
            "applied_verifier_skills": applied_verifier_skill_ids,
            "summary": review_summary,
            "findings": findings_list,
            "reviewer_model": llm_res.get("model_id", reviewer_model),
            "reviewer_family": infer_model_family(str(llm_res.get("model_id", reviewer_model))),
            "anti_bias_distinct_family": assigned_family
            != infer_model_family(str(llm_res.get("model_id", reviewer_model))),
            "mode": llm_res.get("mode"),
            "tokens_in": int(llm_res.get("tokens_in", 0)),
            "tokens_out": int(llm_res.get("tokens_out", 0)),
            "cost_usd": float(llm_res.get("cost_usd", 0.0)),
        }
        if not approved_flag:
            reasons.append(f"CROSS_FAMILY_REVIEW_REJECTED: {'; '.join(findings_list) or review_summary}")

    passed = len(reasons) == 0 and sha_matches_reported
    if not sha_matches_reported:
        reasons.append("DIFF_SHA256_MISMATCH: runner reported diff_sha256 does not match computed snapshot hash.")

    return {
        "verdict": "PASS" if passed else "FAIL",
        "passed": passed,
        "computed_diff_sha256": computed_diff_sha256,
        "sha_matches_reported": sha_matches_reported,
        "model_provenance_ok": model_ok,
        "scope_check": scope_res,
        "secret_scan": {"passed": len(secret_hits) == 0, "findings": secret_hits},
        "crystallized_rules_check": rules_res,
        "runner_verify_ok": runner_verify_ok,
        "independent_sandbox_check": sandbox_res,
        "cross_family_review": cross_family_review,
        "failure_reasons": reasons,
    }
