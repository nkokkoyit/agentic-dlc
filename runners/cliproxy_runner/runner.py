#!/usr/bin/env python3
"""ADLC 3.2 — Standalone Pluggable CLIProxy Runner ("The Hands").

Zero-Overlap Boundary:
  - This runner NEVER imports `app.*` from the ADLC Control Plane Brain.
  - It communicates with ADLC Brain exclusively over HTTP Runner Protocol:
      POST /workers/register -> POST /workers/lease -> POST /workers/heartbeat -> POST /workers/submit
  - It executes Work Orders using the exact `assigned_model` selected dynamically by ADLC Brain
    from the live CLIProxyAPI `/v1/models` inventory, calling CLIProxyAPI directly.
  - Supports two pluggable drivers:
      1. `cliproxy_openai` (default): lightweight OpenAI tool-calling execution loop via CLIProxyAPI
      2. `external_cli`: wraps external coding CLIs (Claude Code, Codex CLI, OpenCode, Aider) pointed at CLIProxyAPI
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

TOOL_SPECS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files inside the repository workspace (relative paths).",
            "parameters": {
                "type": "object",
                "properties": {"subdir": {"type": "string", "description": "Optional relative subdirectory"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read UTF-8 text content of a repository file (optionally sliced by 1-indexed start_line/end_line).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer", "description": "Optional 1-indexed start line (inclusive)"},
                    "end_line": {"type": "integer", "description": "Optional 1-indexed end line (inclusive)"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Create or overwrite a UTF-8 file inside the repository workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "replace_in_file",
            "description": "Replace an exact substring inside an existing file.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old_text": {"type": "string"},
                    "new_text": {"type": "string"},
                },
                "required": ["path", "old_text", "new_text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_verify",
            "description": "Run the Work Order verification command(s) locally inside the repository.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
]


def _norm_rel(path_str: str) -> str:
    cleaned = (path_str or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def compute_canonical_diff_sha256(
    *,
    files_snapshot: dict[str, str],
    git_diff: str,
    changed_files: list[str],
    commit_sha: str,
) -> str:
    payload = {
        "commit_sha": (commit_sha or "").strip(),
        "changed_files": sorted(_norm_rel(p) for p in changed_files if (p or "").strip()),
        "git_diff": git_diff or "",
        "files_snapshot": {
            _norm_rel(k): v for k, v in sorted(files_snapshot.items(), key=lambda kv: _norm_rel(kv[0]))
        },
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _safe_resolve(repo_dir: Path, rel_path: str) -> Path:
    norm = _norm_rel(rel_path)
    if not norm or norm.startswith("/") or ".." in PurePosixPath(norm).parts:
        raise ValueError(f"Unsafe relative path: {rel_path}")
    target = (repo_dir / norm).resolve()
    root = repo_dir.resolve()
    if not target.is_relative_to(root):
        raise ValueError(f"Path escapes repo workspace: {rel_path}")
    return target


def _run_cmd(argv: list[str], *, cwd: Path, env: dict[str, str] | None = None, timeout: int = 120) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return proc.returncode, out.strip()
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, f"TIMEOUT after {timeout}s\n{stdout}\n{stderr}".strip()


def _run_verify_commands(repo_dir: Path, verify_commands: list[Any]) -> tuple[int, str]:
    if not verify_commands:
        return 0, "(no verify_commands configured)"
    clean_env = dict(os.environ)
    clean_env.setdefault("PYTHONPATH", ".")
    clean_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    clean_env.setdefault("PYTEST_ADDOPTS", "-o cache_dir=/tmp/adlc-runner-pytest-cache")  # nosec B108
    clean_env.setdefault("RUFF_CACHE_DIR", "/tmp/adlc-runner-ruff-cache")  # nosec B108
    logs: list[str] = []
    for raw_cmd in verify_commands:
        argv = list(raw_cmd) if isinstance(raw_cmd, list) else shlex.split(str(raw_cmd))
        if not argv:
            continue
        code, out = _run_cmd(argv, cwd=repo_dir, env=clean_env, timeout=180)
        logs.append(f"$ {' '.join(argv)}\n[exit={code}]\n{out[:3000]}")
        if code != 0:
            return code, "\n\n".join(logs)
    return 0, "\n\n".join(logs)


class StandaloneCLIProxyRunner:
    """Stateless pluggable execution worker communicating with ADLC Brain & CLIProxyAPI over HTTP."""

    def __init__(
        self,
        *,
        brain_url: str,
        worker_api_key: str,
        cliproxy_base_url: str,
        cliproxy_api_key: str,
        worker_id: str,
        driver: str = "cliproxy_openai",
        external_cmd: str = "",
        workspaces_root: str = "/tmp/adlc-runner-workspaces",  # nosec B108
        git_push: bool = False,
        max_steps: int = 24,
        enable_cross_family_review: bool = True,
    ):
        self.brain_url = brain_url.rstrip("/")
        self.worker_api_key = worker_api_key.strip()
        self.cliproxy_base_url = cliproxy_base_url.rstrip("/")
        if not self.cliproxy_base_url.endswith("/v1"):
            self.cliproxy_base_url = f"{self.cliproxy_base_url}/v1"
        self.cliproxy_api_key = cliproxy_api_key.strip()
        self.worker_id = worker_id
        self.driver = driver.strip().lower()
        self.external_cmd = external_cmd.strip()
        self.workspaces_root = Path(workspaces_root)
        self.git_push = git_push
        self.max_steps = max(2, max_steps)
        self.enable_cross_family_review = enable_cross_family_review

    def _brain_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.worker_api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _proxy_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "adlc-pluggable-runner/3.2",
        }
        if self.cliproxy_api_key:
            headers["Authorization"] = f"Bearer {self.cliproxy_api_key}"
        return headers

    def register(self) -> dict[str, Any]:
        payload = {
            "worker_id": self.worker_id,
            "runner_type": self.driver,
            "capabilities": ["git", "python", "cliproxy", self.driver],
            "status": "ONLINE",
            "metadata": {
                "cliproxy_base_url": self.cliproxy_base_url,
                "git_push_enabled": self.git_push,
            },
        }
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(f"{self.brain_url}/workers/register", headers=self._brain_headers(), json=payload)
            resp.raise_for_status()
            return resp.json()

    def lease(self, *, project_id: str | None = None, lease_ttl_sec: int = 300) -> dict[str, Any] | None:
        payload: dict[str, Any] = {"worker_id": self.worker_id, "lease_ttl_sec": lease_ttl_sec}
        if project_id:
            payload["project_id"] = project_id
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(f"{self.brain_url}/workers/lease", headers=self._brain_headers(), json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data.get("work_order") if data.get("leased") else None

    def heartbeat(self, *, order_id: str, progress_note: str = "") -> None:
        with httpx.Client(timeout=15.0) as client:
            client.post(
                f"{self.brain_url}/workers/heartbeat",
                headers=self._brain_headers(),
                json={"worker_id": self.worker_id, "order_id": order_id, "progress_note": progress_note},
            )

    def _prepare_git_repo(self, work_order: dict[str, Any]) -> Path:
        order_id = str(work_order["order_id"])
        repo_url = str(work_order.get("repo_url") or "").strip()
        base_branch = str(work_order.get("base_branch") or "main").strip()
        target_branch = str(work_order.get("target_branch") or f"adlc/{order_id}").strip()

        ws_dir = self.workspaces_root / f"{order_id}-a{work_order.get('attempt', 1)}"
        if ws_dir.exists():
            shutil.rmtree(ws_dir)
        ws_dir.mkdir(parents=True, exist_ok=True)
        repo_dir = ws_dir / "repo"

        if repo_url:
            code, out = _run_cmd(
                ["git", "clone", "--depth", "50", "--branch", base_branch, repo_url, str(repo_dir)],
                cwd=ws_dir,
                timeout=180,
            )
            if code != 0:
                raise RuntimeError(f"git clone failed ({code}): {out}")
            _run_cmd(["git", "checkout", "-B", target_branch], cwd=repo_dir)
        else:
            repo_dir.mkdir(parents=True, exist_ok=True)
            _run_cmd(["git", "init", "-b", base_branch], cwd=repo_dir)
            _run_cmd(["git", "checkout", "-B", target_branch], cwd=repo_dir)

        _run_cmd(["git", "config", "user.name", f"ADLC Runner ({self.worker_id})"], cwd=repo_dir)
        _run_cmd(["git", "config", "user.email", "adlc-runner@local.invalid"], cwd=repo_dir)
        return repo_dir

    def _execute_cliproxy_tool_loop(self, repo_dir: Path, work_order: dict[str, Any]) -> dict[str, Any]:
        assigned_model = str(work_order.get("assigned_model") or "")
        ctx = work_order.get("context_pack") or {}
        allowed_paths = list(work_order.get("allowed_paths") or [])
        verify_commands = list(work_order.get("verify_commands") or [])

        system_prompt = (
            "You are a stateless ADLC Pluggable Coding Runner.\n"
            "Execute ONLY the assigned Work Order inside the repository workspace using the provided tools.\n"
            "Rules:\n"
            "1. Stay strictly inside `allowed_paths` if specified. Never edit `.env`, `.github/workflows/`, or secrets.\n"
            "2. Follow every injected Role Skill (`injected_skills` Doer Guide), Gotcha, and Active Crystallized Rule in the Context Pack.\n"
            "3. Always call `run_verify` before finishing so tests/lint pass.\n"
            "4. When done and verified, respond with a concise plain-text summary of changes made."
        )
        user_payload = {
            "order_id": work_order.get("order_id"),
            "goal": work_order.get("goal"),
            "spec_markdown": work_order.get("spec_markdown"),
            "allowed_paths": allowed_paths,
            "verify_commands": verify_commands,
            "execution_strategy": ctx.get("execution_strategy", {}),
            "injected_skills": ctx.get("injected_skills", []),
            "injected_gotchas": ctx.get("injected_gotchas", []),
            "active_rules_summary": ctx.get("active_rules_summary", []),
            "previous_failure_feedback": ctx.get("previous_failure_feedback", ""),
        }
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False, indent=2)},
        ]

        total_in = 0
        total_out = 0
        final_summary = ""
        last_verify_code: int | None = None
        last_verify_out = ""

        with httpx.Client(timeout=300.0) as client:
            for step in range(1, self.max_steps + 1):
                self.heartbeat(order_id=str(work_order["order_id"]), progress_note=f"step {step}/{self.max_steps}")
                body = {
                    "model": assigned_model,
                    "messages": messages,
                    "tools": TOOL_SPECS,
                    "tool_choice": "auto",
                    "temperature": 0.1,
                    "max_tokens": 8192,
                }
                resp: httpx.Response | None = None
                last_exc: Exception | None = None
                for attempt_idx in range(1, 5):
                    try:
                        resp = client.post(
                            f"{self.cliproxy_base_url}/chat/completions",
                            headers=self._proxy_headers(),
                            json=body,
                        )
                        if resp.status_code in (429, 500, 502, 503, 504, 520, 522, 524) and attempt_idx < 4:
                            time.sleep(min(20.0, 2.0 * (2 ** (attempt_idx - 1))))
                            continue
                        resp.raise_for_status()
                        last_exc = None
                        break
                    except (httpx.TimeoutException, httpx.TransportError) as exc:
                        last_exc = exc
                        if attempt_idx < 4:
                            time.sleep(min(20.0, 2.0 * (2 ** (attempt_idx - 1))))
                            continue
                        raise
                if last_exc is not None:
                    raise last_exc
                assert resp is not None
                data = resp.json()
                usage = data.get("usage") or {}
                total_in += int(usage.get("prompt_tokens", 0))
                total_out += int(usage.get("completion_tokens", 0))

                choice = (data.get("choices") or [{}])[0]
                finish_reason = str(choice.get("finish_reason") or "")
                msg = choice.get("message") or {}
                tool_calls = msg.get("tool_calls") or []
                content = msg.get("content") or ""

                assistant_entry: dict[str, Any] = {"role": "assistant", "content": content}
                if tool_calls:
                    assistant_entry["tool_calls"] = tool_calls
                messages.append(assistant_entry)

                if not tool_calls:
                    if finish_reason == "length" and step < self.max_steps:
                        messages.append(
                            {
                                "role": "user",
                                "content": "Your previous output hit max_tokens before calling tools. Call write_file directly with concise, complete code now.",
                            }
                        )
                        continue
                    final_summary = str(content).strip()
                    break

                for tc in tool_calls:
                    fn = (tc.get("function") or {}).get("name", "")
                    raw_args = (tc.get("function") or {}).get("arguments") or "{}"
                    try:
                        args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                    except ValueError:
                        args = {}
                    tool_out = self._dispatch_tool(repo_dir, fn, args, verify_commands)
                    if fn == "run_verify":
                        last_verify_code = tool_out.get("exit_code")
                        last_verify_out = str(tool_out.get("output") or "")
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.get("id", f"call_{step}"),
                            "content": json.dumps(tool_out, ensure_ascii=False)[:20000],
                        }
                    )

        if verify_commands and last_verify_code is None:
            last_verify_code, last_verify_out = _run_verify_commands(repo_dir, verify_commands)

        return {
            "model_used": assigned_model,
            "tokens_in": total_in,
            "tokens_out": total_out,
            "runner_summary": final_summary or f"Completed {work_order.get('order_id')} via {assigned_model}.",
            "verify_exit_code": last_verify_code if last_verify_code is not None else 0,
            "verify_output": last_verify_out,
        }

    def _dispatch_tool(
        self, repo_dir: Path, name: str, args: dict[str, Any], verify_commands: list[Any]
    ) -> dict[str, Any]:
        try:
            if name == "list_files":
                sub = str(args.get("subdir") or "").strip()
                base = _safe_resolve(repo_dir, sub) if sub else repo_dir
                files: list[str] = []
                for p in sorted(base.rglob("*")):
                    if ".git" in p.parts or "__pycache__" in p.parts or ".venv" in p.parts:
                        continue
                    if p.is_file():
                        files.append(str(p.relative_to(repo_dir)).replace("\\", "/"))
                        if len(files) >= 300:
                            break
                return {"ok": True, "files": files}

            if name == "read_file":
                target = _safe_resolve(repo_dir, str(args.get("path") or ""))
                if not target.exists():
                    return {"ok": False, "error": f"File not found: {args.get('path')}"}
                text = target.read_text(encoding="utf-8", errors="replace")
                lines = text.splitlines()
                total_lines = len(lines)
                start_line = args.get("start_line")
                end_line = args.get("end_line")
                if start_line is not None or end_line is not None:
                    s_idx = max(1, int(start_line or 1))
                    e_idx = min(total_lines, int(end_line or total_lines))
                    sliced = "\n".join(lines[s_idx - 1 : e_idx])
                    return {
                        "ok": True,
                        "path": args.get("path"),
                        "total_lines": total_lines,
                        "start_line": s_idx,
                        "end_line": e_idx,
                        "content": sliced[:18000],
                    }
                return {"ok": True, "path": args.get("path"), "total_lines": total_lines, "content": text[:18000]}

            if name == "write_file":
                target = _safe_resolve(repo_dir, str(args.get("path") or ""))
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(str(args.get("content") or ""), encoding="utf-8")
                return {"ok": True, "path": args.get("path"), "bytes_written": target.stat().st_size}

            if name == "replace_in_file":
                target = _safe_resolve(repo_dir, str(args.get("path") or ""))
                if not target.exists():
                    return {"ok": False, "error": f"File not found: {args.get('path')}"}
                old = str(args.get("old_text") or "")
                new = str(args.get("new_text") or "")
                content = target.read_text(encoding="utf-8")
                if old not in content:
                    return {"ok": False, "error": "old_text not found in file"}
                target.write_text(content.replace(old, new, 1), encoding="utf-8")
                return {"ok": True, "path": args.get("path")}

            if name == "run_verify":
                code, out = _run_verify_commands(repo_dir, verify_commands)
                return {"ok": code == 0, "exit_code": code, "output": out[:8000]}

            return {"ok": False, "error": f"Unknown tool: {name}"}
        except (OSError, ValueError, RuntimeError) as exc:
            return {"ok": False, "error": str(exc)}

    def _execute_external_cli(self, repo_dir: Path, work_order: dict[str, Any]) -> dict[str, Any]:
        if not self.external_cmd:
            raise ValueError("RUNNER_EXTERNAL_CMD is required when driver='external_cli'")
        wo_file = repo_dir.parent / "work_order.json"
        wo_file.write_text(json.dumps(work_order, ensure_ascii=False, indent=2), encoding="utf-8")

        env = dict(os.environ)
        env["OPENAI_BASE_URL"] = self.cliproxy_base_url
        env["OPENAI_API_KEY"] = self.cliproxy_api_key
        env["ANTHROPIC_BASE_URL"] = self.cliproxy_base_url.removesuffix("/v1")
        env["ANTHROPIC_API_KEY"] = self.cliproxy_api_key
        env["ADLC_ASSIGNED_MODEL"] = str(work_order.get("assigned_model") or "")
        env["ADLC_WORK_ORDER_FILE"] = str(wo_file)
        env["ADLC_GOAL"] = str(work_order.get("goal") or "")

        argv = shlex.split(self.external_cmd)
        code, out = _run_cmd(argv, cwd=repo_dir, env=env, timeout=600)
        vcode, vout = _run_verify_commands(repo_dir, list(work_order.get("verify_commands") or []))
        return {
            "model_used": str(work_order.get("assigned_model") or ""),
            "tokens_in": 0,
            "tokens_out": 0,
            "runner_summary": f"external_cli exit={code}: {out[:400]}",
            "verify_exit_code": vcode if code == 0 else code,
            "verify_output": vout or out[:4000],
        }

    def execute_and_submit(self, work_order: dict[str, Any]) -> dict[str, Any]:
        order_id = str(work_order["order_id"])
        target_branch = str(work_order.get("target_branch") or f"adlc/{order_id}").strip()
        repo_dir = self._prepare_git_repo(work_order)

        if self.driver == "external_cli":
            exec_res = self._execute_external_cli(repo_dir, work_order)
        else:
            exec_res = self._execute_cliproxy_tool_loop(repo_dir, work_order)

        # Collect changed/untracked files cleanly (preserve leading porcelain column spaces!)
        status_proc = subprocess.run(
            ["git", "status", "--porcelain", "-uall"],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        ephemeral_parts = {"__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"}
        changed_files: list[str] = []
        for line in (status_proc.stdout or "").splitlines():
            if len(line) >= 4:
                rel = _norm_rel(line[3:].strip().split(" -> ")[-1].strip('"'))
                if not rel or rel.endswith((".pyc", ".pyo")):
                    continue
                if any(part in ephemeral_parts for part in PurePosixPath(rel).parts):
                    continue
                changed_files.append(rel)
        changed_files = sorted(set(changed_files))

        files_snapshot: dict[str, str] = {}
        for rel in changed_files:
            p = repo_dir / rel
            if p.is_file():
                files_snapshot[rel] = p.read_text(encoding="utf-8", errors="replace")

        commit_sha = ""
        git_diff = ""
        if changed_files:
            _run_cmd(["git", "add", "--", *changed_files], cwd=repo_dir)
            _, git_diff = _run_cmd(["git", "diff", "--cached"], cwd=repo_dir)
            c_code, _ = _run_cmd(
                ["git", "commit", "-m", f"adlc({order_id}): {str(work_order.get('goal', ''))[:64]}"],
                cwd=repo_dir,
            )
            if c_code == 0:
                _, commit_sha = _run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_dir)
                if self.git_push and work_order.get("repo_url"):
                    _run_cmd(["git", "push", "-u", "origin", target_branch], cwd=repo_dir, timeout=120)

        diff_sha = compute_canonical_diff_sha256(
            files_snapshot=files_snapshot,
            git_diff=git_diff,
            changed_files=changed_files,
            commit_sha=commit_sha,
        )

        submit_payload = {
            "worker_id": self.worker_id,
            "order_id": order_id,
            "branch_name": target_branch,
            "commit_sha": commit_sha,
            "diff_sha256": diff_sha,
            "changed_files": changed_files,
            "files_snapshot": files_snapshot,
            "git_diff": git_diff,
            "model_used": exec_res["model_used"],
            "tokens_in": exec_res["tokens_in"],
            "tokens_out": exec_res["tokens_out"],
            "runner_summary": exec_res["runner_summary"],
            "verify_exit_code": exec_res["verify_exit_code"],
            "verify_output": exec_res["verify_output"],
            "enable_cross_family_review": self.enable_cross_family_review,
            "run_sandbox_verify": False,
        }
        with httpx.Client(timeout=120.0) as client:
            resp = client.post(
                f"{self.brain_url}/workers/submit",
                headers=self._brain_headers(),
                json=submit_payload,
            )
            resp.raise_for_status()
            return resp.json()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ADLC 3.2 Standalone Pluggable CLIProxy Runner")
    parser.add_argument("--brain-url", default=os.getenv("ADLC_BRAIN_URL", "http://127.0.0.1:18080"))
    parser.add_argument("--worker-key", default=os.getenv("ADLC_WORKER_API_KEY", ""))
    parser.add_argument("--cliproxy-url", default=os.getenv("CLIPROXY_BASE_URL", "http://127.0.0.1:8317/v1"))
    parser.add_argument("--cliproxy-key", default=os.getenv("CLIPROXY_API_KEY", ""))
    parser.add_argument("--worker-id", default=os.getenv("ADLC_WORKER_ID", "cliproxy-runner-1"))
    parser.add_argument("--driver", default=os.getenv("ADLC_RUNNER_DRIVER", "cliproxy_openai"))
    parser.add_argument("--external-cmd", default=os.getenv("ADLC_RUNNER_EXTERNAL_CMD", ""))
    parser.add_argument("--project-id", default=os.getenv("ADLC_RUNNER_PROJECT_ID", ""))
    parser.add_argument("--poll-sec", type=float, default=float(os.getenv("ADLC_RUNNER_POLL_SEC", "5.0")))
    parser.add_argument("--once", action="store_true", help="Lease and process at most one Work Order then exit")
    parser.add_argument("--git-push", action="store_true", default=os.getenv("ADLC_RUNNER_GIT_PUSH") == "1")
    parser.add_argument("--no-cross-review", action="store_true", help="Disable cross-family LLM review on submit")
    args = parser.parse_args(argv)

    runner = StandaloneCLIProxyRunner(
        brain_url=args.brain_url,
        worker_api_key=args.worker_key,
        cliproxy_base_url=args.cliproxy_url,
        cliproxy_api_key=args.cliproxy_key,
        worker_id=args.worker_id,
        driver=args.driver,
        external_cmd=args.external_cmd,
        git_push=args.git_push,
        enable_cross_family_review=not args.no_cross_review,
    )
    runner.register()

    while True:
        wo = runner.lease(project_id=args.project_id or None)
        if wo:
            res = runner.execute_and_submit(wo)
            print(json.dumps({"order_id": wo["order_id"], "result": res}, ensure_ascii=False, indent=2))
            if args.once:
                return 0
        else:
            if args.once:
                print(json.dumps({"leased": False, "message": "No QUEUED Work Order available"}))
                return 0
            time.sleep(max(1.0, args.poll_sec))


if __name__ == "__main__":
    sys.exit(main())
