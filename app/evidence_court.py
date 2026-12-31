"""ADLC 2.8 — Tiered Evidence-Only Arbitration Protocol.

Replaces subjective text debate with executable proof in Sandbox :ro:
- Tier 2 (FinOps-aware): `single_proposer_adversarial` (1 proposer patch + 1 adversarial test)
- Tier 3 / Critical Path: `blind_triad_matrix` (3 blind model-family proposals -> 0-token survival
  short-circuit -> Round 2 adversarial falsification with Anti-Troll 3-condition gate -> Round 3
  deterministic survival matrix + 0-token tie-breaker or Move 37 synthesizer trigger).
"""

from __future__ import annotations

import ast
import hashlib
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class CandidateProposal:
    author_family: str  # anthropic | google | openai
    target_file: str
    patched_source: str
    assumptions: list[str] = field(default_factory=list)
    blast_radius_nodes: int = 1
    diff_lines: int = 0


@dataclass
class AdversarialAttack:
    author_family: str
    target_family: str
    test_code: str
    test_file_name: str = "test_adversarial_attack.py"


def _cyclomatic_complexity(source_code: str) -> int:
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return 999
    score = 1
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.With, ast.IfExp)):
            score += 1
        elif isinstance(node, ast.BoolOp):
            score += max(1, len(node.values) - 1)
    return score


def _check_contract_clean_test(test_code: str) -> tuple[bool, str]:
    """Anti-Troll Check 1: block tests that tamper with private internals (`._`) or skip assertions."""
    if "assert " not in test_code and "pytest.raises" not in test_code:
        return False, "Adversarial test must include at least one assertion or pytest.raises"
    try:
        tree = ast.parse(test_code)
    except SyntaxError as exc:
        return False, f"SyntaxError in adversarial test: {exc}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr.startswith("_") and not node.attr.startswith("__"):
            return False, f"Contract violation: accessing private attribute '.{node.attr}'"
    return True, "ok"


def _run_test_against_source(
    *,
    target_file: str,
    source_code: str,
    test_file: str,
    test_code: str,
    extra_files: dict[str, str] | None = None,
    timeout_sec: float = 8.0,
) -> tuple[bool, int]:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="adlc_court_") as td:
        root = Path(td)

        def _put(rel: str, content: str) -> None:
            norm = rel.lstrip("/")
            if ".." in Path(norm).parts:
                raise ValueError(f"Unsafe path: {rel}")
            p = root / norm
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")

        _put(target_file, source_code)
        _put(test_file, test_code)
        for rel, content in (extra_files or {}).items():
            _put(rel, content)

        try:
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-x", "--tb=no", test_file.lstrip("/")],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            passed = proc.returncode == 0
        except subprocess.TimeoutExpired:
            passed = False
    return passed, int((time.monotonic() - t0) * 1000.0)


def evaluate_evidence_arbitration(
    *,
    autonomy_tier: str,
    context_payload: str,
    existing_test_file: str,
    existing_test_code: str,
    proposals: list[CandidateProposal],
    attacks: list[AdversarialAttack] | None = None,
    extra_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run deterministic 0-token Evidence-Only Arbitration over blind proposals & adversarial tests."""
    context_sha256 = hashlib.sha256((context_payload or "").encode("utf-8")).hexdigest()
    protocol_mode = "single_proposer_adversarial" if autonomy_tier == "tier_2" else "blind_triad_matrix"

    if not proposals:
        return {
            "context_sha256": context_sha256,
            "protocol_mode": protocol_mode,
            "status": "HITL_ESCALATED",
            "winner_family": None,
            "short_circuited": False,
            "survival_matrix": {},
            "valid_kills": [],
            "rejected_attacks": [],
            "llm_tokens_used": 0,
        }

    # Round 1: 0-Token Survival Gate on existing test suite
    r1_results: dict[str, dict[str, Any]] = {}
    survivors: list[CandidateProposal] = []
    for prop in proposals:
        ok, ms = _run_test_against_source(
            target_file=prop.target_file,
            source_code=prop.patched_source,
            test_file=existing_test_file,
            test_code=existing_test_code,
            extra_files=extra_files,
        )
        r1_results[prop.author_family] = {
            "existing_tests_passed": ok,
            "exec_ms": ms,
            "complexity": _cyclomatic_complexity(prop.patched_source),
            "blast_radius_nodes": prop.blast_radius_nodes,
            "diff_lines": prop.diff_lines or len(prop.patched_source.splitlines()),
        }
        if ok:
            survivors.append(prop)

    if not survivors:
        return {
            "context_sha256": context_sha256,
            "protocol_mode": protocol_mode,
            "status": "HITL_ESCALATED",
            "winner_family": None,
            "short_circuited": False,
            "round1_results": r1_results,
            "survival_matrix": {},
            "valid_kills": [],
            "rejected_attacks": [],
            "reason": "All Round-1 proposals failed existing baseline tests",
            "llm_tokens_used": 0,
        }

    # Short-circuit in Tier 3 if only 1 candidate survived Round 1 (saves 100% of Round 2 cost!)
    if protocol_mode == "blind_triad_matrix" and len(survivors) == 1 and not attacks:
        only = survivors[0]
        return {
            "context_sha256": context_sha256,
            "protocol_mode": protocol_mode,
            "status": "CONVERGED",
            "winner_family": only.author_family,
            "short_circuited": True,
            "round1_results": r1_results,
            "survival_matrix": {only.author_family: {"kills_taken": 0, "survived": True}},
            "valid_kills": [],
            "rejected_attacks": [],
            "llm_tokens_used": 0,
        }

    # Round 2: Adversarial Falsification with 3-condition Anti-Troll Gate
    prop_by_family = {p.author_family: p for p in survivors}
    valid_kills: list[dict[str, Any]] = []
    rejected_attacks: list[dict[str, Any]] = []

    for atk in attacks or []:
        contract_ok, contract_reason = _check_contract_clean_test(atk.test_code)
        if not contract_ok:
            rejected_attacks.append(
                {
                    "author_family": atk.author_family,
                    "target_family": atk.target_family,
                    "reason": contract_reason,
                }
            )
            continue

        target_prop = prop_by_family.get(atk.target_family)
        if target_prop is None:
            rejected_attacks.append(
                {
                    "author_family": atk.author_family,
                    "target_family": atk.target_family,
                    "reason": "Target family did not survive Round 1",
                }
            )
            continue

        # Anti-Troll Check 2 (Self-Consistency): in triad mode, attacker's own patch MUST pass its own test
        self_pass = True
        if atk.author_family in prop_by_family and atk.author_family != atk.target_family:
            attacker_prop = prop_by_family[atk.author_family]
            self_pass, _ = _run_test_against_source(
                target_file=attacker_prop.target_file,
                source_code=attacker_prop.patched_source,
                test_file=atk.test_file_name,
                test_code=atk.test_code,
                extra_files=extra_files,
            )
            if not self_pass:
                rejected_attacks.append(
                    {
                        "author_family": atk.author_family,
                        "target_family": atk.target_family,
                        "reason": "Failed self-consistency: attacker's own patch failed its own adversarial test",
                    }
                )
                continue

        # Anti-Troll Check 3 (Actual Kill): test MUST FAIL on target's patch
        target_pass, exec_ms = _run_test_against_source(
            target_file=target_prop.target_file,
            source_code=target_prop.patched_source,
            test_file=atk.test_file_name,
            test_code=atk.test_code,
            extra_files=extra_files,
        )
        if target_pass:
            rejected_attacks.append(
                {
                    "author_family": atk.author_family,
                    "target_family": atk.target_family,
                    "reason": "No kill: target patch passed the adversarial test",
                }
            )
            continue

        valid_kills.append(
            {
                "author_family": atk.author_family,
                "target_family": atk.target_family,
                "test_file_name": atk.test_file_name,
                "test_code": atk.test_code,
                "self_pass": self_pass,
                "target_fail": True,
                "exec_ms": exec_ms,
                "is_valid_kill": True,
            }
        )

    # Round 3: Deterministic Cross-Matrix Evaluation
    matrix: dict[str, dict[str, Any]] = {}
    undefeated: list[CandidateProposal] = []
    for prop in survivors:
        killed_by: list[str] = []
        for kill in valid_kills:
            if kill["target_family"] == prop.author_family:
                killed_by.append(kill["author_family"])
                continue
            # Also verify if another valid kill breaks this candidate
            passed_other, _ = _run_test_against_source(
                target_file=prop.target_file,
                source_code=prop.patched_source,
                test_file=kill["test_file_name"],
                test_code=kill["test_code"],
                extra_files=extra_files,
            )
            if not passed_other:
                killed_by.append(kill["author_family"])
        matrix[prop.author_family] = {
            "kills_taken": len(killed_by),
            "killed_by": sorted(set(killed_by)),
            "survived": len(killed_by) == 0,
            **r1_results[prop.author_family],
        }
        if not killed_by:
            undefeated.append(prop)

    if len(undefeated) == 1:
        winner = undefeated[0].author_family
        status = "CONVERGED"
        tie_breaker_used = False
    elif len(undefeated) > 1:
        # 0-Token Deterministic Tie-Breaker: smallest blast radius -> lowest cyclomatic complexity -> fewest diff lines
        undefeated.sort(
            key=lambda p: (
                r1_results[p.author_family]["blast_radius_nodes"],
                r1_results[p.author_family]["complexity"],
                r1_results[p.author_family]["diff_lines"],
                p.author_family,
            )
        )
        winner = undefeated[0].author_family
        status = "CONVERGED"
        tie_breaker_used = True
    else:
        # Mutual Destruction -> trigger Move 37 Synthesizer with all valid kill tests as acceptance suite
        winner = "move37_synth"
        status = "SYNTHESIS"
        tie_breaker_used = False

    return {
        "context_sha256": context_sha256,
        "protocol_mode": protocol_mode,
        "status": status,
        "winner_family": winner,
        "short_circuited": False,
        "tie_breaker_used": tie_breaker_used,
        "round1_results": r1_results,
        "survival_matrix": matrix,
        "valid_kills": valid_kills,
        "rejected_attacks": rejected_attacks,
        "regression_tests_harvested": len(valid_kills),
        "llm_tokens_used": 0,
    }
