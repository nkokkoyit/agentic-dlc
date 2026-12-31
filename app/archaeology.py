"""ADLC 2.6 — 0-Token Reverse-Spec Archaeology (Git Forensics, Implicit Coupling & Brownfield Dossier).

Prevents AI agents from breaking Chesterton's Fence on mature Brownfield repositories by
extracting historical fix/revert hotspots and implicit co-change edges directly from git history
(filtering bulk commits > `max_files_per_commit` to eliminate noise) plus PII-redacted runtime errors.
"""

from __future__ import annotations

import itertools
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from app.policy_engine import PIIRedactor

_FIX_COMMIT_RE = re.compile(r"\b(?:fix|hotfix|bugfix|patch|cve|security|incident)\b", re.IGNORECASE)
_REVERT_COMMIT_RE = re.compile(r"\b(?:revert|rollback|backout)\b", re.IGNORECASE)


def parse_git_numstat_log(
    raw_log: str,
    *,
    max_files_per_commit: int = 15,
    min_shared_fixes: int = 3,
    min_co_change_ratio: float = 0.40,
) -> dict[str, Any]:
    """Parse `git log --numstat` output into file fragility signals & implicit co-change edges."""
    commits: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None

    for line in (raw_log or "").splitlines():
        if line.startswith("ADLC_COMMIT|"):
            if cur is not None:
                commits.append(cur)
            parts = line.split("|", 3)
            cur = {
                "sha": parts[1] if len(parts) > 1 else "",
                "date": parts[2] if len(parts) > 2 else "",
                "subject": parts[3] if len(parts) > 3 else "",
                "files": [],
            }
            continue
        if cur is None or not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) >= 3:
            fpath = cols[2].strip()
            if fpath:
                cur["files"].append(fpath)
    if cur is not None:
        commits.append(cur)

    file_churn: Counter[str] = Counter()
    file_reverts: Counter[str] = Counter()
    file_notes: dict[str, list[dict[str, str]]] = defaultdict(list)
    pair_counts: Counter[tuple[str, str]] = Counter()
    pair_last_date: dict[tuple[str, str], str] = {}
    file_fix_commits: Counter[str] = Counter()
    skipped_bulk_commits = 0

    for c in commits:
        unique_files = sorted(set(c["files"]))
        if not unique_files:
            continue
        if len(unique_files) > max_files_per_commit:
            skipped_bulk_commits += 1
            continue

        subj = PIIRedactor.redact(c["subject"]).redacted_text
        is_revert = bool(_REVERT_COMMIT_RE.search(subj))
        is_fix = is_revert or bool(_FIX_COMMIT_RE.search(subj))
        event_kind = "revert" if is_revert else ("fix" if is_fix else "change")

        for f in unique_files:
            file_churn[f] += 1
            if is_revert:
                file_reverts[f] += 1
            if is_fix:
                file_fix_commits[f] += 1
                if len(file_notes[f]) < 5:
                    file_notes[f].append(
                        {
                            "commit": c["sha"][:10],
                            "date": c["date"],
                            "type": event_kind,
                            "msg": subj[:140],
                        }
                    )

        if is_fix and len(unique_files) >= 2:
            for a, b in itertools.combinations(unique_files, 2):
                pair_counts[(a, b)] += 1
                if (a, b) not in pair_last_date:
                    pair_last_date[(a, b)] = c["date"]

    signals: list[dict[str, Any]] = []
    for f, churn in sorted(file_churn.items(), key=lambda kv: (-kv[1], kv[0])):
        reverts = file_reverts[f]
        if reverts >= 2 or churn >= 5:
            fragility = "HIGH_FRAGILITY"
        elif churn >= 2:
            fragility = "MODERATE"
        else:
            fragility = "STABLE"
        signals.append(
            {
                "file_path": f,
                "churn_count": churn,
                "revert_count": reverts,
                "fix_count": file_fix_commits[f],
                "fragility_level": fragility,
                "historical_notes": file_notes[f][:3],
            }
        )

    implicit_edges: list[dict[str, Any]] = []
    for (a, b), shared in sorted(pair_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        if shared < min_shared_fixes:
            continue
        denom = max(1, min(file_fix_commits[a], file_fix_commits[b]))
        ratio = round(min(1.0, shared / denom), 3)
        if ratio >= min_co_change_ratio:
            implicit_edges.append(
                {
                    "source_file": a,
                    "target_file": b,
                    "shared_fix_count": shared,
                    "co_change_ratio": ratio,
                    "last_co_changed": pair_last_date.get((a, b), ""),
                }
            )

    return {
        "commits_scanned": len(commits),
        "skipped_bulk_commits": skipped_bulk_commits,
        "signals": signals,
        "implicit_edges": implicit_edges,
        "llm_tokens_used": 0,
    }


def scan_git_repository_archaeology(
    repo_path: str,
    *,
    max_commits: int = 200,
    max_files_per_commit: int = 15,
    min_shared_fixes: int = 3,
    min_co_change_ratio: float = 0.40,
) -> dict[str, Any]:
    """Run 0-token git forensics on a local git repository."""
    path = Path(repo_path).resolve()
    if not (path / ".git").exists():
        raise ValueError(f"Not a git repository: {repo_path}")

    proc = subprocess.run(
        [
            "git",
            "log",
            f"-n{max(1, int(max_commits))}",
            "--pretty=format:ADLC_COMMIT|%H|%aI|%s",
            "--numstat",
        ],
        cwd=str(path),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git log failed: {proc.stderr.strip()}")

    return parse_git_numstat_log(
        proc.stdout,
        max_files_per_commit=max_files_per_commit,
        min_shared_fixes=min_shared_fixes,
        min_co_change_ratio=min_co_change_ratio,
    )


def build_preflight_dossier(
    *,
    target_files: list[str],
    signals: list[dict[str, Any]],
    implicit_edges: list[dict[str, Any]],
    prod_errors: list[dict[str, Any]] | None = None,
    max_chars: int = 1100,
) -> dict[str, Any]:
    """Assemble a compact (<300 token / ~1100 char) Brownfield Pre-Flight Dossier."""
    target_set = {f.lstrip("./") for f in target_files}
    sig_map = {s["file_path"].lstrip("./"): s for s in signals}

    lines: list[str] = ["[ADLC PRE-FLIGHT ARCHAEOLOGY DOSSIER]"]
    high_fragility: list[str] = []
    hidden_blast: set[str] = set()

    for f in sorted(target_set):
        s = sig_map.get(f)
        if s:
            if s["fragility_level"] == "HIGH_FRAGILITY":
                high_fragility.append(f)
            notes = "; ".join(f"{n['commit']}({n['type']}): {n['msg']}" for n in s.get("historical_notes", [])[:2])
            lines.append(
                f"- {f} [{s['fragility_level']}, churn={s['churn_count']}, reverts={s['revert_count']}]"
                + (f" | {notes}" if notes else "")
            )

    for edge in implicit_edges:
        src = edge["source_file"].lstrip("./")
        dst = edge["target_file"].lstrip("./")
        if src in target_set and dst not in target_set:
            hidden_blast.add(f"{dst} (co={edge['co_change_ratio']})")
        elif dst in target_set and src not in target_set:
            hidden_blast.add(f"{src} (co={edge['co_change_ratio']})")

    if hidden_blast:
        lines.append("- Hidden Co-Change Blast Radius: " + ", ".join(sorted(hidden_blast)[:6]))

    matched_errs = [
        e
        for e in (prod_errors or [])
        if e.get("file_path", "").lstrip("./") in target_set
    ][:3]
    if matched_errs:
        err_str = "; ".join(
            f"{e['error_signature']} (x{e.get('occurrences_90d', 1)})" for e in matched_errs
        )
        lines.append(f"- Top Prod Exceptions (90d): {err_str}")

    dossier_text = "\n".join(lines)
    if len(dossier_text) > max_chars:
        dossier_text = dossier_text[: max_chars - 3] + "..."

    return {
        "dossier_text": dossier_text,
        "estimated_tokens": max(1, len(dossier_text) // 4),
        "high_fragility_files": high_fragility,
        "hidden_blast_radius": sorted(hidden_blast),
        "runtime_hazards_count": len(matched_errs),
        "llm_tokens_used": 0,
    }
