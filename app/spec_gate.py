"""ADLC 2.4 — Stateless Goldfish Spec Gate (Upstream Comprehension & Implementation Readiness).

Inspired by Google's Elephant-Goldfish Model (EGM), this gate runs *before* DAG planning:
1. 0-Token Deterministic Implementation Readiness Check: verifies file paths, API/interface
   signatures, data schema/state, error/edge-case handling, and verification plan, while
   flagging unquantified hand-wavy markers (TBD, TODO, maybe, etc.).
2. Stateless Goldfish Comprehension Check: optionally invokes `code_small` with ZERO prior
   conversation history (strict context isolation) to paraphrase the spec and surface blind spots.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_FILE_PATH_RE = re.compile(
    r"(?:^|[\s`('\"])((?:src|app|tests|alembic|scripts|docs|policies)/[A-Za-z0-9_.\-/]+\.[A-Za-z0-9]+)",
    re.MULTILINE,
)
_API_OR_INTERFACE_RE = re.compile(
    r"(?:\b(?:GET|POST|PUT|PATCH|DELETE)\s+`?/[A-Za-z0-9_/{}\-]+|\bdef\s+\w+\(|\bclass\s+\w+|\binterface\s+\w+)",
    re.IGNORECASE,
)
_SCHEMA_OR_STATE_RE = re.compile(
    r"\b(?:CREATE\s+TABLE|schema|migration|alembic|table|column|payload|JSON|state|primary\s+key|foreign\s+key)\b",
    re.IGNORECASE,
)
_EDGE_CASE_RE = re.compile(
    r"\b(?:error|fallback|timeout|retry|rollback|401|403|404|409|422|429|validation|edge\s+case|idempoten|pii|security|rate[- ]?limit)\b",
    re.IGNORECASE,
)
_VERIFICATION_RE = re.compile(
    r"\b(?:pytest|unittest|ruff|bandit|test_\w+|acceptance|smoke\s*test|verify|ci\s+gate|contract\s+parity)\b",
    re.IGNORECASE,
)
_AMBIGUOUS_TERM_RE = re.compile(
    r"\b(?:TBD|TBA|TODO|FIXME|maybe|somehow|as\s+needed|probably|tbd\b|etc\.\s*$)",
    re.IGNORECASE | re.MULTILINE,
)


def compute_spec_sha256(spec_markdown: str) -> str:
    return hashlib.sha256(spec_markdown.encode("utf-8")).hexdigest()


def evaluate_implementation_readiness(
    spec_markdown: str,
    *,
    min_score: float = 80.0,
    allow_ambiguity_warnings: bool = False,
) -> dict[str, Any]:
    """0-token deterministic Implementation Readiness check on a design specification."""
    text = (spec_markdown or "").strip()
    if not text:
        return {
            "spec_sha256": compute_spec_sha256(""),
            "readiness_score": 0.0,
            "passed": False,
            "pillars": {
                "file_paths": False,
                "api_or_interface": False,
                "data_schema_or_state": False,
                "error_and_edge_cases": False,
                "verification_plan": False,
            },
            "referenced_files": [],
            "missing_sections": [
                "file_paths",
                "api_or_interface",
                "data_schema_or_state",
                "error_and_edge_cases",
                "verification_plan",
            ],
            "ambiguous_terms": ["empty_spec"],
            "llm_tokens_used": 0,
        }

    referenced_files = sorted(set(_FILE_PATH_RE.findall(text)))
    pillars = {
        "file_paths": len(referenced_files) > 0,
        "api_or_interface": bool(_API_OR_INTERFACE_RE.search(text)),
        "data_schema_or_state": bool(_SCHEMA_OR_STATE_RE.search(text)),
        "error_and_edge_cases": bool(_EDGE_CASE_RE.search(text)),
        "verification_plan": bool(_VERIFICATION_RE.search(text)),
    }
    missing_sections = [k for k, ok in pillars.items() if not ok]
    score = round((sum(1 for ok in pillars.values() if ok) / len(pillars)) * 100.0, 2)
    ambiguous_terms = sorted({m.group(0).strip() for m in _AMBIGUOUS_TERM_RE.finditer(text)})

    passed = score >= min_score and (allow_ambiguity_warnings or len(ambiguous_terms) == 0)
    return {
        "spec_sha256": compute_spec_sha256(text),
        "readiness_score": score,
        "passed": passed,
        "pillars": pillars,
        "referenced_files": referenced_files,
        "missing_sections": missing_sections,
        "ambiguous_terms": ambiguous_terms,
        "llm_tokens_used": 0,
    }


class GoldfishSpecGate:
    """Stateless Goldfish Spec Gate combining 0-token readiness + optional context-stripped LLM check."""

    SYSTEM_PROMPT = (
        "You are a stateless Goldfish software design reviewer. You have ZERO prior conversation history. "
        "Read ONLY the provided specification and return strict JSON with keys: "
        '{"paraphrased_intent": "<1-2 sentence summary>", '
        '"blind_spots": ["<concrete missing assumption or edge case>"], '
        '"comprehension_verdict": "CLEAR" or "NEEDS_CLARIFICATION"}. '
        "If anything required for unambiguous implementation is missing, set comprehension_verdict to NEEDS_CLARIFICATION."
    )

    def __init__(self, maas_gateway: Any | None = None):
        self.maas_gateway = maas_gateway

    def review_spec(
        self,
        *,
        run_id: str,
        spec_markdown: str,
        use_llm: bool = False,
        min_readiness_score: float = 80.0,
    ) -> dict[str, Any]:
        """Run deterministic readiness + optional stateless Goldfish comprehension review."""
        readiness = evaluate_implementation_readiness(
            spec_markdown,
            min_score=min_readiness_score,
            allow_ambiguity_warnings=False,
        )
        result: dict[str, Any] = {
            **readiness,
            "context_isolated": True,
            "mode": "deterministic_0token",
            "comprehension_verdict": "CLEAR" if readiness["passed"] else "NEEDS_CLARIFICATION",
            "paraphrased_intent": "",
            "blind_spots": [f"Missing required spec pillar: {s}" for s in readiness["missing_sections"]]
            + [f"Ambiguous marker found: {t}" for t in readiness["ambiguous_terms"]],
            "tokens_used": 0,
            "cost_usd": 0.0,
        }

        if not use_llm or self.maas_gateway is None or not readiness["passed"]:
            return result

        # Context-stripped call: pass ONLY spec_markdown, never conversation history
        llm_res = self.maas_gateway.complete_sync(
            run_id=run_id,
            role="code_small",
            system_prompt=self.SYSTEM_PROMPT,
            user_prompt=f"<spec_document>\n{spec_markdown[:12000]}\n</spec_document>",
            max_tokens=400,
            channel="goldfish_spec_gate",
        )
        tokens_used = int(llm_res.get("tokens_in", 0)) + int(llm_res.get("tokens_out", 0))
        cost_usd = float(llm_res.get("cost_usd", 0.0))
        result["tokens_used"] = tokens_used
        result["cost_usd"] = cost_usd

        if llm_res.get("mode") == "mock_dry_run":
            result["mode"] = "deterministic_fallback"
            return result

        raw_content = str(llm_res.get("content") or "").strip()
        try:
            # Extract JSON block if wrapped in markdown fences
            json_match = re.search(r"\{.*\}", raw_content, re.DOTALL)
            parsed = json.loads(json_match.group(0) if json_match else raw_content)
            verdict = str(parsed.get("comprehension_verdict", "CLEAR")).upper()
            if verdict not in ("CLEAR", "NEEDS_CLARIFICATION"):
                verdict = "NEEDS_CLARIFICATION"
            result["mode"] = "goldfish_llm_live"
            result["comprehension_verdict"] = verdict
            result["paraphrased_intent"] = str(parsed.get("paraphrased_intent", ""))[:500]
            llm_blind_spots = [str(x) for x in parsed.get("blind_spots", []) if str(x).strip()]
            result["blind_spots"] = llm_blind_spots
            result["passed"] = readiness["passed"] and verdict == "CLEAR"
        except (json.JSONDecodeError, TypeError, ValueError):
            result["mode"] = "deterministic_fallback"
        return result
