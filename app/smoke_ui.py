SMOKE_CONSOLE_HTML = """<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ADLC 2.0 — Interactive Smoke-Test Console</title>
  <style>
    :root {
      --bg: #0b1020; --panel: #131a2e; --border: #253052;
      --text: #e6ecf7; --muted: #93a3c7; --accent: #4f8cff;
      --ok: #22c55e; --warn: #f59e0b; --err: #ef4444;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
    header {
      padding: 16px 24px; border-bottom: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
      background: #0f1629;
    }
    header h1 { margin: 0; font-size: 18px; letter-spacing: 0.2px; }
    .badges { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    .badge { font-size: 12px; padding: 4px 10px; border-radius: 999px; background: #1c2642; border: 1px solid var(--border); color: var(--muted); }
    .badge.ok { color: #86efac; border-color: #166534; background: #052e16; }
    .badge.err { color: #fca5a5; border-color: #991b1b; background: #450a0a; }
    main { max-width: 1280px; margin: 0 auto; padding: 20px; display: grid; gap: 16px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; display: flex; flex-direction: column; gap: 10px; }
    .card h2 { margin: 0; font-size: 15px; display: flex; justify-content: space-between; align-items: center; }
    .sub { font-size: 12px; color: var(--muted); }
    textarea, input, select {
      width: 100%; background: #0b1020; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 8px 10px; font-size: 13px; font-family: inherit;
    }
    textarea { min-height: 70px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; }
    button {
      background: var(--accent); color: white; border: none; border-radius: 8px;
      padding: 8px 12px; font-size: 13px; font-weight: 600; cursor: pointer;
    }
    button.sec { background: #1e2948; color: var(--text); border: 1px solid var(--border); }
    button.warn { background: #b45309; }
    button:disabled { opacity: 0.5; cursor: wait; }
    pre {
      margin: 0; background: #070b16; border: 1px solid #1e2845; border-radius: 8px;
      padding: 10px; font-size: 12px; overflow: auto; max-height: 260px; white-space: pre-wrap; word-break: break-word;
      color: #cbd5e1;
    }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { border-bottom: 1px solid var(--border); padding: 6px 8px; text-align: left; }
    th { color: var(--muted); font-weight: 600; }
    a { color: #7cb3ff; text-decoration: none; }
    a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Agentic ADLC 2.2 — Hardened Control Plane Console</h1>
      <div class="sub">Zero-Trust 3-Role RBAC · Volume Subpath Sandbox · FinOps 80%/100% Guard · Closed-Loop HITL</div>
    </div>
    <div class="badges" id="healthBadges">
      <span class="badge">Đang kiểm tra /health...</span>
      <a class="badge" href="/docs" target="_blank">Swagger /docs ↗</a>
    </div>
    <div class="row" style="width:100%; align-items:center;">
      <input id="adlcToken" type="password" placeholder="Nhập Bearer API Key (worker / verifier / human_admin) để gọi API bảo vệ..." style="max-width:440px;" />
      <button class="sec" onclick="saveToken()">Lưu Token (Session)</button>
      <button class="sec" onclick="clearToken()">Xóa Token</button>
      <span class="sub" id="tokenStatus">Chưa nạp API Key</span>
    </div>
  </header>

  <main>
    <div class="grid">
      <!-- 1. Dynamic DAG Planner -->
      <section class="card">
        <h2>1. Dynamic DAG Planner <span class="sub">Shortcut vs Swarm</span></h2>
        <input id="dagGoal" value="Xây dựng hệ thống học và thi thử HSK 1-6 chuẩn Prod" />
        <div class="row">
          <button onclick="runDAG()">Sinh DAG</button>
          <button class="sec" onclick="setDAG('Hotfix lỗi chia cho 0 trong hàm parse_phone')">Mẫu Hotfix (Cắt mạch)</button>
          <button class="sec" onclick="setDAG('Xây dựng hệ thống ATS tương tự TopCV cho SMB với PDF CV parser và PII')">Mẫu ATS Swarm</button>
        </div>
        <pre id="dagOut">Bấm "Sinh DAG" để kiểm tra...</pre>
      </section>

      <!-- 2. ChromaDB Gotchas RAG -->
      <section class="card">
        <h2>2. Long-Term Vector Memory <span class="sub">ChromaDB RAG</span></h2>
        <input id="ragQuery" value="Upload PDF CV scan 20MB PII CCCD XSS Nghi dinh 13/2023" />
        <div class="row">
          <button onclick="runRAG()">Truy vấn Gotchas (Top-3)</button>
          <button class="sec" onclick="setRAG('Hien thi ho so profile ung vien HTML card XSS')">Thử Gotcha XSS (Run 2)</button>
        </div>
        <pre id="ragOut">Bấm "Truy vấn Gotchas" để kiểm tra...</pre>
      </section>

      <!-- 3. 4-Stage TeamDecisionEngine -->
      <section class="card">
        <h2>3. TeamDecisionEngine (4 Tầng) <span class="sub">Policy + MCDA + XAI</span></h2>
        <div class="row">
          <button onclick="runDecision('ats_async')">Tranh biện ATS: Sync vs Async</button>
          <button class="warn" onclick="runDecision('pii_veto')">Test Hard Veto PII (Tier 3)</button>
          <button class="sec" onclick="runDecision('low_margin')">Test Sát nút → HITL</button>
        </div>
        <pre id="decOut">Chọn 1 kịch bản tranh biện để kiểm tra & lưu XAI vào PostgreSQL...</pre>
      </section>

      <!-- 4. Hardened Isolated Sandbox -->
      <section class="card">
        <h2>4. Isolated Sandbox Runner <span class="sub">Zero-Egress / Subpath / :ro / PII</span></h2>
        <div class="row">
          <button onclick="runSandbox('egress')">Test Chặn Egress</button>
          <button class="sec" onclick="runSandbox('secops_ro')">Test SecOps :ro</button>
          <button class="sec" onclick="runSandbox('pii')">Test Che PII/Secret</button>
          <button class="warn" onclick="runSandbox('timeout')">Test Timeout Kill (2s)</button>
        </div>
        <pre id="sbxOut">Chọn 1 kịch bản chạy container thực tế qua docker-socket-proxy...</pre>
      </section>

      <!-- 5. Live CLIProxyAPI MaaS Completion -->
      <section class="card" style="grid-column: 1 / -1;">
        <h2>5. Live CLIProxyAPI MaaS Gateway <span class="sub" id="routerUrlLabel">gateway.example.com</span></h2>
        <div class="row">
          <select id="llmRole" style="max-width: 280px;">
            <option value="code_small">code_small (nhanh/rẻ — Qwen/Flash)</option>
            <option value="secops">secops (review — Gemini Pro)</option>
            <option value="planner">planner (suy luận — Claude Sonnet)</option>
            <option value="arbitrator">arbitrator (trọng tài — GPT/o3)</option>
          </select>
          <button onclick="runLiveLLM(this)">Gọi CLIProxy Live</button>
          <button class="sec" onclick="loadModels()">Xem /maas/models</button>
        </div>
        <textarea id="llmPrompt">Hãy nêu ngắn gọn 3 rủi ro bảo mật lớn nhất khi xây dựng hệ thống ATS nhận file CV PDF tại Việt Nam.</textarea>
        <pre id="llmOut">Bấm "Gọi CLIProxy Live" để test gọi thật kèm ghi vết OTel vào PostgreSQL...</pre>
      </section>
    </div>

    <!-- 6. Live PostgreSQL Audit & PDCA Tables -->
    <section class="card">
      <h2>
        6. Dữ liệu Kiểm toán & PDCA Thực tế (PostgreSQL)
        <button class="sec" onclick="loadOverview()">Làm mới</button>
      </h2>
      <div class="grid">
        <div>
          <div class="sub" style="margin-bottom:6px;"><b>PDCA Metrics (Run 1 vs Run 2)</b></div>
          <div id="pdcaTable">Đang tải...</div>
        </div>
        <div>
          <div class="sub" style="margin-bottom:6px;"><b>OTel Agent Traces (CLIProxy Live)</b></div>
          <div id="tracesTable">Đang tải...</div>
        </div>
      </div>
      <div style="margin-top:8px;">
        <div class="sub" style="margin-bottom:6px;"><b>XAI Debate Records gần nhất</b></div>
        <div id="debatesTable">Đang tải...</div>
      </div>
    </section>
  </main>

  <script>
    function getToken() {
      return sessionStorage.getItem('adlc_api_token') || '';
    }
    function syncTokenUI() {
      const tok = getToken();
      document.getElementById('adlcToken').value = tok;
      document.getElementById('tokenStatus').textContent = tok ? 'Đã nạp Bearer Token (sessionStorage)' : 'Chưa nạp API Key';
    }
    function saveToken() {
      const v = document.getElementById('adlcToken').value.trim();
      if (v) sessionStorage.setItem('adlc_api_token', v);
      syncTokenUI();
      loadOverview();
    }
    function clearToken() {
      sessionStorage.removeItem('adlc_api_token');
      syncTokenUI();
    }

    async function api(path, opts = {}) {
      const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
      const tok = getToken();
      if (tok) headers['Authorization'] = 'Bearer ' + tok;
      const r = await fetch(path, { ...opts, headers });
      const txt = await r.text();
      try { return { ok: r.ok, status: r.status, data: JSON.parse(txt) }; }
      catch { return { ok: r.ok, status: r.status, data: txt }; }
    }

    function makeBadge(text, cls, href) {
      const node = document.createElement(href ? 'a' : 'span');
      node.className = 'badge' + (cls ? ' ' + cls : '');
      node.textContent = text;
      if (href) { node.href = href; node.target = '_blank'; }
      return node;
    }

    async function loadHealth() {
      const res = await api('/health');
      const el = document.getElementById('healthBadges');
      el.replaceChildren();
      const d = res.data;
      if (res.ok && (d.status === 'healthy' || d.status === 'degraded')) {
        const gw = d.llm_gateway || d.cliproxy || d.nine_router || {};
        const gwTag = (gw.gateway || 'cliproxy') + ' · ' + (gw.base_url || '') + ' (' + (gw.discovered_models_count || '?') + ' models)';
        document.getElementById('routerUrlLabel').textContent = gwTag;
        el.appendChild(makeBadge('Cluster: ' + String(d.status).toUpperCase(), d.status === 'healthy' ? 'ok' : '', null));
        el.appendChild(makeBadge('Gateway: ' + String(gw.gateway || 'cliproxy').toUpperCase(), gw.ok ? 'ok' : 'err', null));
        el.appendChild(makeBadge('Redis AOF', d.redis && d.redis.ok ? 'ok' : 'err', null));
        el.appendChild(makeBadge('Chroma (' + (d.chroma ? d.chroma.gotchas_count : 0) + ' Gotchas)', d.chroma && d.chroma.ok ? 'ok' : 'err', null));
        el.appendChild(makeBadge('Postgres', d.postgres && d.postgres.ok ? 'ok' : 'err', null));
        el.appendChild(makeBadge('Docker Proxy (Subpath)', d.docker_proxy && d.docker_proxy.ok ? 'ok' : 'err', null));
        el.appendChild(makeBadge('Swagger /docs ↗', '', '/docs'));
      } else {
        el.appendChild(makeBadge('Health Error (' + res.status + ')', 'err', null));
      }
    }
    syncTokenUI();

    function setDAG(v) { document.getElementById('dagGoal').value = v; runDAG(); }
    async function runDAG() {
      const goal = document.getElementById('dagGoal').value;
      const res = await api('/dag/plan', { method: 'POST', body: JSON.stringify({ goal }) });
      document.getElementById('dagOut').textContent = JSON.stringify(res.data, null, 2);
    }

    function setRAG(v) { document.getElementById('ragQuery').value = v; runRAG(); }
    async function runRAG() {
      const query = document.getElementById('ragQuery').value;
      const res = await api('/memory/gotchas/query', { method: 'POST', body: JSON.stringify({ query, top_k: 3 }) });
      document.getElementById('ragOut').textContent = JSON.stringify(res.data, null, 2);
    }

    async function runDecision(preset) {
      const runId = 'ui-smoke-' + Math.random().toString(16).slice(2, 8);
      await api('/runs', { method: 'POST', body: JSON.stringify({ run_id: runId, goal_description: 'UI Smoke: ' + preset }) });
      let payload;
      if (preset === 'ats_async') {
        payload = {
          run_id: runId, topic: 'ATS CV Parsing: Sync REST vs Async Redis Queue',
          gotcha_refs: ['GOTCHA-04', 'GOTCHA-19'], arbitrator_model: 'Farm',
          proposals: [
            { option_id: 'sync_rest', agent_role: 'techlead', model_id: 'cx/gpt-6-astra', summary: 'Sync REST LLM parsing', sla_score: 4.0, cost_score: 6.0, security_risk: 5.5, reversibility: 7.0 },
            { option_id: 'async_redis_ws', agent_role: 'secops', model_id: 'cx/gpt-5.6-sol-review', summary: 'Async Redis Queue + WebSocket', sla_score: 9.5, cost_score: 4.0, security_risk: 1.5, reversibility: 9.0 }
          ]
        };
      } else if (preset === 'pii_veto') {
        payload = {
          run_id: runId, topic: 'Cache raw unencrypted CCCD/Phone (NĐ 13/2023 test)',
          category: 'cache_strategy',
          proposals: [
            { option_id: 'plaintext_pii_cache', agent_role: 'techlead', model_id: 'cx/gpt-6-astra', summary: 'Plaintext PII cache', sla_score: 10.0, cost_score: 1.0, security_risk: 9.0, reversibility: 9.0, exposes_unencrypted_pii: true }
          ]
        };
      } else {
        payload = {
          run_id: runId, topic: 'Near-tie choice at round 2 -> Confidence Margin HITL', rounds_used: 2,
          proposals: [
            { option_id: 'option_a', agent_role: 'techlead', model_id: 'cx/gpt-6-astra', summary: 'Option A', sla_score: 8.0, cost_score: 4.0, security_risk: 2.0, reversibility: 8.0 },
            { option_id: 'option_b', agent_role: 'secops', model_id: 'cx/gpt-5.6-sol-review', summary: 'Option B', sla_score: 7.9, cost_score: 4.0, security_risk: 2.0, reversibility: 8.0 }
          ]
        };
      }
      const res = await api('/decision/evaluate', { method: 'POST', body: JSON.stringify(payload) });
      document.getElementById('decOut').textContent = JSON.stringify(res.data, null, 2);
      loadOverview();
    }

    async function runSandbox(kind) {
      const runId = 'ui-sbx-' + Math.random().toString(16).slice(2, 8);
      document.getElementById('sbxOut').textContent = 'Đang chạy ephemeral container cô lập...';
      let body;
      if (kind === 'egress') {
        body = {
          run_id: runId, files: { 't.txt': 'ok' },
          command: ['python3', '-c', "import urllib.request; urllib.request.urlopen('https://example.com', timeout=2)"]
        };
      } else if (kind === 'secops_ro') {
        body = {
          run_id: runId, workspace_mode: 'ro', actor: 'secops_ui',
          files: { 'app.py': 'print("ok")' },
          command: ['python3', '-c', "open('app.py','a').write('# hack')"]
        };
      } else if (kind === 'pii') {
        body = {
          run_id: runId, files: { 't.txt': 'ok' },
          command: ['python3', '-c', "print('LEAK: sk-1234567890abcdefghijklmnop | SDT: 0912345678 | CCCD: 001095012345 | hr@example.com')"]
        };
      } else {
        body = {
          run_id: runId, files: { 't.txt': 'ok' }, timeout_sec: 2,
          command: ['python3', '-c', 'while True: pass']
        };
      }
      const res = await api('/sandbox/exec', { method: 'POST', body: JSON.stringify(body) });
      document.getElementById('sbxOut').textContent = JSON.stringify(res.data, null, 2);
      loadHealth();
      loadOverview();
    }

    async function loadModels() {
      const res = await api('/maas/models');
      document.getElementById('llmOut').textContent = JSON.stringify(res.data, null, 2);
    }

    async function runLiveLLM(btn) {
      btn.disabled = true;
      document.getElementById('llmOut').textContent = 'Đang gọi 9Router live...';
      try {
        const runId = 'ui-llm-' + Math.random().toString(16).slice(2, 8);
        await api('/runs', { method: 'POST', body: JSON.stringify({ run_id: runId, goal_description: 'UI Live 9Router Smoke Test' }) });
        const role = document.getElementById('llmRole').value;
        const user_prompt = document.getElementById('llmPrompt').value;
        const res = await api('/maas/complete', {
          method: 'POST',
          body: JSON.stringify({
            run_id: runId, role, action_name: 'ui_smoke_completion',
            system_prompt: 'Trả lời súc tích bằng tiếng Việt.', user_prompt, max_tokens: 350
          })
        });
        document.getElementById('llmOut').textContent = JSON.stringify(res.data, null, 2);
        loadOverview();
      } finally {
        btn.disabled = false;
      }
    }

    function renderSafeTable(containerId, rows, cols) {
      const container = document.getElementById(containerId);
      container.replaceChildren();
      if (!rows || !rows.length) {
        const empty = document.createElement('div');
        empty.className = 'sub';
        empty.textContent = 'Chưa có dữ liệu.';
        container.appendChild(empty);
        return;
      }
      const table = document.createElement('table');
      const thead = document.createElement('thead');
      const trHead = document.createElement('tr');
      for (const c of cols) {
        const th = document.createElement('th');
        th.textContent = c;
        trHead.appendChild(th);
      }
      thead.appendChild(trHead);
      const tbody = document.createElement('tbody');
      for (const r of rows) {
        const tr = document.createElement('tr');
        for (const c of cols) {
          const td = document.createElement('td');
          const val = r[c];
          td.textContent = (val !== null && typeof val === 'object') ? JSON.stringify(val) : String(val ?? '');
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
      table.appendChild(thead);
      table.appendChild(tbody);
      container.appendChild(table);
    }

    async function loadOverview() {
      const res = await api('/ui/overview');
      if (!res.ok) return;
      const d = res.data;
      renderSafeTable('pdcaTable', d.pdca_metrics, ['sprint_name', 'error_rate', 'reduction_pct', 'automation_rate', 'adaptation_time_sec']);
      renderSafeTable('tracesTable', (d.agent_traces || []).slice(0, 8), ['agent_role', 'model_id', 'action_name', 'tokens_in', 'tokens_out', 'cost_usd']);
      renderSafeTable('debatesTable', (d.debate_records || []).slice(0, 6), ['debate_id', 'topic', 'autonomy_tier', 'selected_option', 'arbitrator_score', 'move37_present', 'escalated_to_human']);
    }

    loadHealth();
    loadOverview();
  </script>
</body>
</html>
"""
