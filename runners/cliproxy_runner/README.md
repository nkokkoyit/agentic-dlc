# ADLC 3.2 — Pluggable CLIProxy Runner ("The Hands")

Standalone stateless execution worker decoupled 100% from the ADLC Control Plane Brain (`app/`).

## Separation of Duties
- **ADLC Brain (`app/`)**: Issues Work Orders, dynamically selects `assigned_model` and a distinct-family `reviewer_model` from live CLIProxyAPI `/v1/models`, injects Top-K Gotchas + Active 0-token Rules, independently verifies every Runner submission, and locks HITL Gate 3 by `diff_sha256`.
- **Pluggable Runner (`runners/cliproxy_runner/`)**: Polls `POST /workers/lease`, executes the Work Order on an isolated git branch `adlc/<order_id>` calling CLIProxyAPI directly with `assigned_model`, commits/pushes the branch, and submits deliverables to `POST /workers/submit`.

## Drivers
1. **`cliproxy_openai` (default):** Lightweight OpenAI tool-calling loop over CLIProxyAPI (`list_files`, `read_file`, `write_file`, `replace_in_file`, `run_verify`).
2. **`external_cli`:** Wraps any external CLI coding agent (Claude Code CLI, Codex CLI, OpenCode, Aider) by pointing `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` to CLIProxyAPI and passing `ADLC_ASSIGNED_MODEL` + `ADLC_WORK_ORDER_FILE`.

## Usage
```bash
# Run once (CI / batch / smoke)
python3 runners/cliproxy_runner/runner.py \
  --brain-url http://127.0.0.1:18080 \
  --worker-key "$ADLC_WORKER_API_KEY" \
  --cliproxy-url https://gateway.example.com/v1 \
  --cliproxy-key "$CLIPROXY_API_KEY" \
  --worker-id cliproxy-runner-1 \
  --once

# Or start as an isolated Docker container alongside ADLC Brain:
docker compose --profile runner up -d adlc-cliproxy-runner
```
