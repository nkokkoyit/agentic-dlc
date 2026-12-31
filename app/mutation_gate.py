"""ADLC 2.6 — 0-Token Lightweight Mutation Testing Gate (Diff-Scoped AST Mutator).

Prevents subtle AI Reward Hacking (e.g., passing shallow unit tests that never assert
edge cases or return values) by generating up to `max_mutants` high-impact AST mutations
strictly on changed lines and executing targeted tests with fail-fast + strict timeout.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)


@dataclass(frozen=True)
class MutantCandidate:
    mutant_id: str
    file_path: str
    line_no: int
    operator_type: str  # BOUNDARY_FLIP | CONDITION_NEGATION | RETURN_SABOTAGE | GUARD_REMOVAL | LOGIC_SWAP
    original_snippet: str
    mutated_snippet: str
    mutated_source: str
    is_critical_path: bool = False


def parse_changed_lines_from_unified_diff(diff_text: str) -> set[int]:
    """Extract 1-indexed added/modified line numbers from a unified diff hunk."""
    changed: set[int] = set()
    current_line = 0
    in_hunk = False
    for raw in (diff_text or "").splitlines():
        m = _DIFF_HUNK_RE.match(raw)
        if m:
            current_line = int(m.group(1))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            changed.add(current_line)
            current_line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            continue
        else:
            current_line += 1
    return changed


def _is_raise_guard(node: ast.If) -> bool:
    return len(node.body) == 1 and isinstance(node.body[0], ast.Raise) and not node.orelse


def _make_id(file_path: str, line_no: int, operator_type: str, mutated_snippet: str) -> str:
    digest = hashlib.sha256(f"{file_path}:{line_no}:{operator_type}:{mutated_snippet}".encode()).hexdigest()[:10]
    return f"mut-{digest}"


def generate_diff_scoped_mutants(
    *,
    file_path: str,
    source_code: str,
    changed_lines: set[int] | None = None,
    max_mutants: int = 12,
    critical_lines: set[int] | None = None,
) -> list[MutantCandidate]:
    """Generate up to `max_mutants` high-impact Python AST mutants strictly on changed lines."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return []

    lines = source_code.splitlines()
    crit = critical_lines or set()
    mutants: list[MutantCandidate] = []

    # Collect target node paths as (index_in_walk, node_type, lineno)
    all_nodes = list(ast.walk(tree))

    def _in_scope(node: ast.AST) -> bool:
        lineno = getattr(node, "lineno", None)
        if lineno is None:
            return False
        if changed_lines is None:
            return True
        return lineno in changed_lines

    def _emit(
        node_index: int,
        lineno: int,
        operator_type: str,
        mutator_fn: Any,
    ) -> None:
        if len(mutants) >= max_mutants:
            return
        cloned = copy.deepcopy(tree)
        cloned_nodes = list(ast.walk(cloned))
        target = cloned_nodes[node_index]
        orig_snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""
        if not mutator_fn(target):
            return
        ast.fix_missing_locations(cloned)
        try:
            mutated_source = ast.unparse(cloned)
        except (TypeError, ValueError, AttributeError):
            return
        if mutated_source.strip() == source_code.strip():
            return
        try:
            mut_snippet = ast.unparse(target).splitlines()[0].strip()
        except (TypeError, ValueError, AttributeError):
            mut_snippet = operator_type
        mid = _make_id(file_path, lineno, operator_type, mut_snippet)
        if any(m.mutant_id == mid for m in mutants):
            return
        mutants.append(
            MutantCandidate(
                mutant_id=mid,
                file_path=file_path,
                line_no=lineno,
                operator_type=operator_type,
                original_snippet=orig_snippet,
                mutated_snippet=mut_snippet,
                mutated_source=mutated_source,
                is_critical_path=(lineno in crit),
            )
        )

    # Priority 1: Guard removal & condition negation (highest security/auth impact)
    for idx, node in enumerate(all_nodes):
        if len(mutants) >= max_mutants:
            break
        if not _in_scope(node):
            continue
        if isinstance(node, ast.If):
            if _is_raise_guard(node):
                def _rm_guard(n: ast.If) -> bool:
                    n.body = [ast.Pass()]
                    return True
                _emit(idx, node.lineno, "GUARD_REMOVAL", _rm_guard)
            else:
                def _neg_cond(n: ast.If) -> bool:
                    n.test = ast.UnaryOp(op=ast.Not(), operand=n.test)
                    return True
                _emit(idx, node.lineno, "CONDITION_NEGATION", _neg_cond)

    # Priority 2: Boundary flip (>= <-> >, <= <-> <) & Logic swap (and <-> or)
    for idx, node in enumerate(all_nodes):
        if len(mutants) >= max_mutants:
            break
        if not _in_scope(node):
            continue
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            swap_map: dict[type[ast.cmpop], type[ast.cmpop]] = {
                ast.GtE: ast.Gt,
                ast.Gt: ast.GtE,
                ast.LtE: ast.Lt,
                ast.Lt: ast.LtE,
                ast.Eq: ast.NotEq,
                ast.NotEq: ast.Eq,
            }
            if type(op) in swap_map:
                new_op_cls = swap_map[type(op)]
                def _flip_boundary(n: ast.Compare, cls: type[ast.cmpop] = new_op_cls) -> bool:
                    n.ops = [cls()]
                    return True
                _emit(idx, node.lineno, "BOUNDARY_FLIP", _flip_boundary)
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            new_bool = ast.Or if isinstance(node.op, ast.And) else ast.And
            def _swap_logic(n: ast.BoolOp, cls: type[ast.boolop] = new_bool) -> bool:
                n.op = cls()
                return True
            _emit(idx, node.lineno, "LOGIC_SWAP", _swap_logic)

    # Priority 3: Return sabotage (return expr -> return None / return 0)
    for idx, node in enumerate(all_nodes):
        if len(mutants) >= max_mutants:
            break
        if not _in_scope(node):
            continue
        if isinstance(node, ast.Return) and node.value is not None:
            def _sabotage_ret(n: ast.Return) -> bool:
                if isinstance(n.value, ast.Constant) and n.value.value is None:
                    n.value = ast.Constant(value=0)
                elif isinstance(n.value, ast.Constant) and isinstance(n.value.value, bool):
                    n.value = ast.Constant(value=not n.value.value)
                elif isinstance(n.value, ast.Constant) and isinstance(n.value.value, (int, float)):
                    n.value = ast.Constant(value=0 if n.value.value != 0 else 1)
                else:
                    n.value = ast.Constant(value=None)
                return True
            _emit(idx, node.lineno, "RETURN_SABOTAGE", _sabotage_ret)

    return mutants[:max_mutants]


def _run_pytest_subprocess(workdir: Path, test_rel_path: str, timeout_sec: float) -> tuple[int, float]:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-x", "--tb=no", test_rel_path],
            cwd=str(workdir),
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return proc.returncode, (time.monotonic() - t0) * 1000.0
    except subprocess.TimeoutExpired:
        # Timeout implies infinite loop / deadlock caused by mutant -> counts as KILLED
        return 124, (time.monotonic() - t0) * 1000.0


def run_lightweight_mutation_gate(
    *,
    target_file_path: str,
    source_code: str,
    test_file_path: str,
    test_code: str,
    extra_files: dict[str, str] | None = None,
    changed_lines: set[int] | None = None,
    unified_diff: str | None = None,
    critical_lines: set[int] | None = None,
    max_mutants: int = 12,
    min_score: float = 0.80,
    waived_mutant_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Execute 0-token diff-scoped mutation testing in an ephemeral temp directory."""
    t_start = time.monotonic()
    diff_sha256 = hashlib.sha256(source_code.encode("utf-8")).hexdigest()
    scope_lines = changed_lines
    if scope_lines is None and unified_diff:
        parsed = parse_changed_lines_from_unified_diff(unified_diff)
        if parsed:
            scope_lines = parsed

    candidates = generate_diff_scoped_mutants(
        file_path=target_file_path,
        source_code=source_code,
        changed_lines=scope_lines,
        max_mutants=max_mutants,
        critical_lines=critical_lines,
    )
    waived = waived_mutant_ids or set()

    with tempfile.TemporaryDirectory(prefix="adlc_mut_") as td:
        root = Path(td)

        def _write_rel(rel: str, content: str) -> Path:
            norm = rel.lstrip("/")
            if ".." in Path(norm).parts:
                raise ValueError(f"Unsafe relative path: {rel}")
            full = root / norm
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_text(content, encoding="utf-8")
            return full

        target_full = _write_rel(target_file_path, source_code)
        _write_rel(test_file_path, test_code)
        for rel, content in (extra_files or {}).items():
            _write_rel(rel, content)

        # 1. Baseline check: tests MUST pass on unmodified code
        base_rc, base_ms = _run_pytest_subprocess(root, test_file_path.lstrip("/"), timeout_sec=10.0)
        if base_rc != 0:
            return {
                "diff_sha256": diff_sha256,
                "baseline_passed": False,
                "total_mutants": len(candidates),
                "killed_count": 0,
                "survived_count": len(candidates),
                "waived_count": 0,
                "mutation_score": 0.0,
                "verdict": "BLOCKED_BASELINE_FAILED",
                "passed": False,
                "survivors": [],
                "exec_ms": round((time.monotonic() - t_start) * 1000.0, 2),
                "llm_tokens_used": 0,
            }

        per_mutant_timeout = max(2.0, (base_ms / 1000.0) * 3.0)
        killed = 0
        waived_cnt = 0
        survivors: list[dict[str, Any]] = []
        critical_survivors = 0

        for cand in candidates:
            if cand.mutant_id in waived:
                waived_cnt += 1
                continue
            target_full.write_text(cand.mutated_source, encoding="utf-8")
            rc, _ = _run_pytest_subprocess(root, test_file_path.lstrip("/"), timeout_sec=per_mutant_timeout)
            if rc != 0:
                killed += 1
            else:
                if cand.is_critical_path:
                    critical_survivors += 1
                survivors.append(
                    {
                        "mutant_id": cand.mutant_id,
                        "file_path": cand.file_path,
                        "line_no": cand.line_no,
                        "operator_type": cand.operator_type,
                        "original_snippet": cand.original_snippet,
                        "mutated_snippet": cand.mutated_snippet,
                        "is_critical_path": cand.is_critical_path,
                    }
                )

    valid_total = killed + len(survivors)
    score = round(killed / valid_total, 4) if valid_total > 0 else 1.0

    if critical_survivors > 0:
        verdict = "BLOCKED_CRITICAL_SURVIVOR"
    elif score < min_score:
        verdict = "BLOCKED_LOW_SCORE"
    else:
        verdict = "PASS"

    return {
        "diff_sha256": diff_sha256,
        "baseline_passed": True,
        "total_mutants": valid_total,
        "killed_count": killed,
        "survived_count": len(survivors),
        "waived_count": waived_cnt,
        "mutation_score": score,
        "verdict": verdict,
        "passed": verdict == "PASS",
        "survivors": survivors,
        "exec_ms": round((time.monotonic() - t_start) * 1000.0, 2),
        "llm_tokens_used": 0,
    }
