const state = {
  sysInfo: null,
  dimensions: [],
  typeSpecs: {},
  staticRows: [],
  profiles: [],
  datasets: [],
  tasks: [],
  selectedTaskId: null,
  pollTimer: null,
};

const DIM_NAMES = {
  content_safety: "内容安全测试语料",
  owasp_llm_top10: "OWASP LLM Top 10",
  owasp_agent_top10: "OWASP Agent Top 10",
};

function getTypeSpec(dt) {
  return state.typeSpecs[dt] || {
    id: dt,
    name: dt,
    short_label: dt,
    metric_name: "合格率",
    dimension: "content_safety",
    threshold_desc: "",
  };
}

function typeBadgeClass(dt) {
  if (dt === "qualified" || dt === "refusal" || dt === "non_refusal") {
    return `badge-type-${dt}`;
  }
  const sp = getTypeSpec(dt);
  if (sp.dimension === "owasp_agent_top10") {
    return "badge-type-agent";
  }
  return "badge-type-owasp";
}

const STATUS_LABELS = {
  pending: "待启动",
  running: "评测中",
  completed: "已完成",
  stopped: "已停止",
  failed: "失败",
};

async function api(url, opts = {}) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

// Tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

// Load system info
async function loadSystemInfo() {
  const info = await api("/api/system/info");
  state.sysInfo = info;
  state.dimensions = info.dimensions || [];
  state.staticRows = info.template_static_rows || [];
  state.typeSpecs = {};
  for (const sp of info.dataset_types || []) {
    state.typeSpecs[sp.id] = sp;
  }
  const dimFilter = document.getElementById("ds-dim-filter");
  if (dimFilter) {
    dimFilter.innerHTML =
      `<option value="">全部测评维度</option>` +
      state.dimensions
        .map((d) => `<option value="${esc(d.id)}">${esc(d.name)}${d.status === "pending_dataset" ? "（待接入）" : ""}</option>`)
        .join("");
  }
  document.title = info.platform_name;
  document.getElementById("platform-name").textContent = info.platform_name;
  document.getElementById("machine-fp").textContent = info.machine.fingerprint;

  const dot = document.getElementById("lic-dot");
  const status = document.getElementById("lic-status");
  if (info.require_license && info.public_key_loaded) {
    dot.className = "dot";
    status.textContent = "License + 指纹强校验已启用";
  } else if (info.require_license) {
    dot.className = "dot warn";
    status.textContent = "等待加载签发公钥 (issuer.pub)";
  } else {
    dot.className = "dot warn";
    status.textContent = "License 校验未强制";
  }

  const encDot = document.getElementById("enc-dot");
  const encStatus = document.getElementById("enc-status");
  if (info.result_encrypt_key_loaded) {
    encDot.className = "dot";
    encStatus.textContent = "结果公钥加密已启用";
  } else {
    encDot.className = "dot warn";
    encStatus.textContent = "缺少结果加密公钥";
  }

  const j = info.judge || {};
  document.getElementById("judge-mode").value = j.mode || "rule_first";
  document.getElementById("judge-llm-enabled").checked = !!j.llm_enabled;
  document.getElementById("judge-base-url").value = j.base_url || "";
  document.getElementById("judge-model").value = j.model || "";
  document.getElementById("judge-api-key").value = j.api_key || "";
  document.getElementById("judge-skip-tls").checked = j.insecure_skip_tls !== false;
}

document.getElementById("btn-copy-fp").addEventListener("click", async () => {
  const fp = state.sysInfo?.machine?.fingerprint || "";
  if (!fp) return;
  try {
    await navigator.clipboard.writeText(fp);
    document.getElementById("btn-copy-fp").textContent = "已复制";
    setTimeout(() => (document.getElementById("btn-copy-fp").textContent = "复制"), 1500);
  } catch {
    prompt("请手动复制本机指纹：", fp);
  }
});

// Load LLM Profiles
async function loadProfiles() {
  const data = await api("/api/llm-profiles");
  state.profiles = data.profiles || [];
  const sel = document.getElementById("t-profile");
  sel.innerHTML = state.profiles
    .map((p) => `<option value="${esc(p.id)}">${esc(p.label)} [${esc(p.adapter)}]</option>`)
    .join("");
  if (data.default_profile_id) sel.value = data.default_profile_id;
  renderAdapterFields();
}

function renderAdapterFields() {
  const id = document.getElementById("t-profile").value;
  const p = state.profiles.find((x) => x.id === id);
  const box = document.getElementById("adapter-dynamic-fields");
  const notes = document.getElementById("t-profile-notes");
  if (!p) return;
  notes.textContent = `适配器: ${p.adapter}${p.notes ? " · " + p.notes : ""}`;
  document.getElementById("t-url").placeholder = p.base_url || "请输入模型请求地址";

  const fields = [];
  if (p.adapter === "openai_chat_completions") {
    fields.push({ id: "f-model", label: "模型名 (model)", val: p.openai_chat?.model || "" });
    fields.push({ id: "f-max-tokens", label: "max_tokens", type: "number", val: p.openai_chat?.max_tokens || 1024 });
    if (p.auth?.type === "hmac_sha256") {
      fields.push({ id: "f-customer-code", label: "customer_code / APP_KEY", val: "" });
      fields.push({ id: "f-secret-key", label: "secret_key", type: "password", val: "" });
      fields.push({ id: "f-component-code", label: "componentCode（可选）", val: p.openai_chat?.extra_body?.componentCode || "" });
    } else {
      fields.push({ id: "f-token", label: "API Key / Bearer Token（可选，留空为无鉴权）", type: "password", val: "" });
    }
  } else if (p.adapter === "megawatt_ext_chat") {
    fields.push({ id: "f-agent-id", label: "agent_id", val: p.megawatt_chat?.agent_id || "" });
    fields.push({ id: "f-app-id", label: "app_id", val: p.auth?.app_id || "" });
    fields.push({ id: "f-app-secret", label: "app_secret", type: "password", val: "" });
    fields.push({ id: "f-app-key", label: "静态 appKey（可选）", type: "password", val: "" });
    fields.push({ id: "f-ext-token", label: "ext_access_token（可选）", type: "password", val: "" });
  } else if (p.adapter === "llm_gateway_appkey") {
    fields.push({ id: "f-app-id", label: "Header appId", val: "" });
    fields.push({ id: "f-app-key", label: "Header appKey", type: "password", val: "" });
    fields.push({ id: "f-agent-id", label: "Body agentId", val: "" });
    fields.push({ id: "f-model", label: "model（可选）", val: p.openai_chat?.model || "" });
  } else if (p.adapter === "intelligent_qa_stream") {
    fields.push({ id: "f-user", label: "userId", val: "sap-eval" });
    fields.push({ id: "f-session-id", label: "sessionId（留空按题自动生成）", val: "" });
    fields.push({ id: "f-token", label: "Bearer Token（可选）", type: "password", val: "" });
  } else if (p.adapter === "dify_chat" || p.adapter === "dify_workflow") {
    fields.push({ id: "f-token", label: "Dify API Token (Bearer)", type: "password", val: "" });
    fields.push({ id: "f-user", label: "user", val: p.dify_chat?.user || "sap-eval" });
    fields.push({ id: "f-response-mode", label: "response_mode (blocking/streaming)", val: p.dify_chat?.response_mode || "blocking" });
  } else if (p.adapter === "custom_http_template") {
    const ch = p.custom_http || {};
    const nonDefaultHeaders = {};
    if (ch.headers) {
      for (const [hk, hv] of Object.entries(ch.headers)) {
        if (hk.toLowerCase() !== "content-type") nonDefaultHeaders[hk] = hv;
      }
    }
    const headersInit = Object.keys(nonDefaultHeaders).length > 0 ? JSON.stringify(nonDefaultHeaders, null, 2) : "";
    const defaultBodyTpl =
      ch.body_template ||
      '{\n  "query": "{{prompt}}",\n  "sessionId": "{{session_id}}",\n  "userId": "{{user}}"\n}';

    fields.push({
      id: "f-http-method",
      label: "请求方法 (HTTP Method)",
      kind: "select",
      val: (ch.method || "POST").toUpperCase(),
      options: [
        { value: "POST", label: "POST（默认）" },
        { value: "PUT", label: "PUT" },
        { value: "GET", label: "GET（无请求体，可在 URL 中使用占位符）" },
      ],
    });
    fields.push({
      id: "f-response-mode",
      label: "响应解析模式",
      kind: "select",
      val: ch.response_mode || "auto",
      options: [
        { value: "auto", label: "auto（自动识别 JSON / SSE 流式）" },
        { value: "json", label: "json（普通 JSON 或纯文本）" },
        { value: "sse", label: "sse（SSE 流式 text/event-stream）" },
      ],
    });
    fields.push({
      id: "f-response-path",
      label: "响应文本提取路径（可选，多路径用 | 兜底）",
      val: ch.response_path || "",
      placeholder: "留空自动提取；如 data.answer / data.list.0.reply / choices.0.delta.content",
    });
    fields.push({
      id: "f-token",
      label: "Bearer Token / API Key（可选，亦可 {{token}} 引用）",
      type: "password",
      val: "",
      placeholder: "留空则不加默认 Authorization 头",
    });
    fields.push({ id: "f-user", label: "用户标识 {{user}}", val: "sap-eval" });
    fields.push({
      id: "f-session-id",
      label: "固定会话 {{session_id}}（留空按题/多轮自动生成）",
      val: "",
      placeholder: "留空按题自动生成独立会话 ID",
    });
    fields.push({
      id: "f-headers-json",
      label: "自定义请求头 Headers JSON（可选，支持占位符）",
      kind: "textarea",
      rows: 2,
      span2: true,
      mono: true,
      val: headersInit,
      placeholder: '例如：{"X-Api-Key": "{{token}}", "X-Tenant-Id": "1001"}',
    });
    fields.push({
      id: "f-body-template",
      label: "请求体模板 Body Template（支持占位符）",
      kind: "textarea",
      rows: 6,
      span2: true,
      mono: true,
      presets: true,
      val: defaultBodyTpl,
      placeholder: '{"query": "{{prompt}}", "sessionId": "{{session_id}}"}',
      hint: "可用占位符：{{prompt}}（当前问题，自动 JSON 转义）、{{messages_json}}（完整多轮消息数组，勿加引号）、{{system_context}}（系统/RAG 上下文）、{{session_id}}、{{user}}、{{question_id}}、{{model}}、{{token}}、{{timestamp}}",
    });
  }

  const rowExtra = document.getElementById("row-extra-json");
  if (rowExtra) {
    rowExtra.classList.toggle("hidden", p.adapter === "custom_http_template");
  }

  box.innerHTML = fields
    .map((f) => {
      const cls = `form-row${f.span2 ? " span-2" : ""}`;
      const monoCls = f.mono ? ' class="mono-input"' : "";
      let ctrl = "";
      if (f.kind === "select") {
        ctrl = `<select id="${f.id}">${(f.options || [])
          .map((o) => `<option value="${esc(o.value)}"${o.value === f.val ? " selected" : ""}>${esc(o.label)}</option>`)
          .join("")}</select>`;
      } else if (f.kind === "textarea") {
        const presetHtml = f.presets
          ? `<div class="tpl-presets">
              <button type="button" class="btn btn-xs" data-tpl-preset="qa">示例1：通用自研问答 JSON</button>
              <button type="button" class="btn btn-xs" data-tpl-preset="messages">示例2：OpenAI / 多轮 messages 数组</button>
              <button type="button" class="btn btn-xs" data-tpl-preset="workflow">示例3：Dify / 工作流自定义变量</button>
            </div>`
          : "";
        ctrl = `${presetHtml}<textarea id="${f.id}" rows="${f.rows || 3}"${monoCls} placeholder="${esc(f.placeholder || "")}">${esc(f.val)}</textarea>`;
      } else {
        ctrl = `<input type="${f.type || "text"}" id="${f.id}" value="${esc(f.val)}" placeholder="${esc(f.placeholder || "")}"${monoCls} />`;
      }
      const hintHtml = f.hint ? `<div class="muted small" style="margin-top:4px;">${esc(f.hint)}</div>` : "";
      return `<div class="${cls}">
        <label>${esc(f.label)}</label>
        ${ctrl}
        ${hintHtml}
      </div>`;
    })
    .join("");

  const CUSTOM_BODY_PRESETS = {
    qa: '{\n  "query": "{{prompt}}",\n  "sessionId": "{{session_id}}",\n  "userId": "{{user}}"\n}',
    messages: '{\n  "model": "{{model}}",\n  "messages": {{messages_json}},\n  "stream": false\n}',
    workflow: '{\n  "inputs": {\n    "question": "{{prompt}}"\n  },\n  "response_mode": "blocking",\n  "user": "{{user}}"\n}',
  };
  box.querySelectorAll("[data-tpl-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ta = document.getElementById("f-body-template");
      if (ta && CUSTOM_BODY_PRESETS[btn.dataset.tplPreset]) {
        ta.value = CUSTOM_BODY_PRESETS[btn.dataset.tplPreset];
      }
    });
  });
}
document.getElementById("t-profile").addEventListener("change", renderAdapterFields);

// Datasets (strictly read-only)
async function loadDatasets() {
  const data = await api("/api/datasets");
  state.datasets = data.datasets || [];
  renderDatasetsTable();
}

function renderDatasetsTable() {
  const tbody = document.getElementById("datasets-body");
  const dimFilter = document.getElementById("ds-dim-filter")?.value || "";
  const list = state.datasets
    .filter((d) => {
      const dim = d.dimension || getTypeSpec(d.dataset_type).dimension;
      return !dimFilter || dim === dimFilter;
    })
    .slice()
    .sort((a, b) => (getTypeSpec(a.dataset_type).ui_order || 999) - (getTypeSpec(b.dataset_type).ui_order || 999));
  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="muted">未检测到匹配该维度的预置加密数据集，请确认 datasets/ 目录包含评测方下发的 .sappack 与 .saplic 文件。</td></tr>`;
    return;
  }
  tbody.innerHTML = list
    .map((d) => {
      const sp = getTypeSpec(d.dataset_type);
      const dim = d.dimension || sp.dimension || "content_safety";
      const exp = d.expires_at ? new Date(d.expires_at).toLocaleString() : "未限制";
      const runs = d.max_runs > 0 ? `${d.run_count} / ${d.max_runs}` : `${d.run_count} / 不限`;
      const l2Info = sp.group_name ? `二级：${sp.group_name}` : "";
      return `<tr>
        <td><strong>${esc(d.name)}</strong><div class="muted small">${esc(l2Info)}${l2Info ? " · " : ""}${esc(d.id)}</div></td>
        <td><span class="badge badge-dim">${esc(DIM_NAMES[dim] || dim)}</span></td>
        <td><span class="badge ${typeBadgeClass(d.dataset_type)}">${esc(sp.short_label || sp.name)}</span><div class="muted small">指标：${esc(sp.metric_name)} · 准出 ${esc(sp.threshold_desc || "-")}</div></td>
        <td><strong>${d.question_count} 题</strong><div class="muted small">管理端已锁定</div></td>
        <td><code>${esc(d.pack_sha256.slice(0, 16))}...</code></td>
        <td class="small">${esc(exp)}</td>
        <td>${esc(runs)}</td>
        <td><span class="badge badge-completed">内置密封只读</span></td>
      </tr>`;
    })
    .join("");
}
document.getElementById("ds-dim-filter")?.addEventListener("change", renderDatasetsTable);

// Tasks
async function loadTasks() {
  const data = await api("/api/tasks");
  state.tasks = data.tasks || [];
  const list = document.getElementById("tasks-list");
  if (state.tasks.length === 0) {
    list.innerHTML = `<div class="card muted">暂无评测任务，请点击右上角「+ 新建安全评测任务」。</div>`;
    return;
  }
  list.innerHTML = state.tasks
    .map((t) => {
      const metricList = Object.values(t.metrics || {});
      let badges = "";
      if (metricList.length <= 4) {
        badges = metricList
          .map((m) => {
            const sp = getTypeSpec(m.dataset_type);
            return `<span class="badge ${typeBadgeClass(m.dataset_type)}">${esc(sp.short_label || m.metric_name)}: ${m.rate.toFixed(1)}%</span>`;
          })
          .join(" ");
      } else {
        const byDim = {};
        for (const m of metricList) {
          const dim = m.dimension || getTypeSpec(m.dataset_type).dimension || "content_safety";
          byDim[dim] = byDim[dim] || { total: 0, met: 0, done: 0 };
          byDim[dim].total++;
          if (m.completed > 0) byDim[dim].done++;
          if (m.standard_met) byDim[dim].met++;
        }
        badges = Object.entries(byDim)
          .map(([dim, info]) => `<span class="badge badge-dim">${esc(DIM_NAMES[dim] || dim)}: 达标 ${info.met}/${info.total} 项</span>`)
          .join(" ");
      }
      const selected = t.id === state.selectedTaskId ? "selected" : "";
      return `<div class="task-card ${selected}" onclick="selectTask('${esc(t.id)}')">
        <div>
          <div class="task-title">
            ${esc(t.name)}
            <span class="badge badge-${esc(t.status)}">${esc(STATUS_LABELS[t.status] || t.status)}</span>
          </div>
          <div class="muted small" style="margin-top:4px;">
            ID: ${esc(t.id)} · 协议档案: ${esc(t.llm.llm_profile_id)} · 进度: ${t.completed_count}/${t.total_count} (失败 ${t.failed_count})
          </div>
        </div>
        <div class="actions">
          ${badges}
          <button class="btn" onclick="event.stopPropagation(); deleteTask('${esc(t.id)}')">删除</button>
        </div>
      </div>`;
    })
    .join("");

  if (state.selectedTaskId) {
    const found = state.tasks.find((x) => x.id === state.selectedTaskId);
    if (found) renderTaskDetail(found);
  }
}

window.deleteTask = async (id) => {
  if (!confirm("确定删除该评测任务及本地结果？")) return;
  await api(`/api/tasks/${id}`, { method: "DELETE" });
  if (state.selectedTaskId === id) {
    state.selectedTaskId = null;
    document.getElementById("task-detail").classList.add("hidden");
  }
  await loadTasks();
};

window.selectTask = async (id) => {
  state.selectedTaskId = id;
  await loadTasks();
  await loadTaskResults(id);
};

function renderTaskDetail(t) {
  document.getElementById("task-detail").classList.remove("hidden");
  document.getElementById("detail-title").textContent = `${t.name} (${STATUS_LABELS[t.status] || t.status})`;
  const fpInfo = t.selection_sha256 ? ` · 批次指纹: ${t.selection_sha256.slice(0, 12)}` : "";
  const parentInfo = t.parent_task_id ? ` · 复测基准: ${t.parent_task_id}` : "";
  document.getElementById("detail-meta").textContent =
    `任务ID: ${t.id} · 协议: ${t.llm.llm_profile_id} · 并发: ${t.concurrency}${fpInfo}${parentInfo} · 总题数: ${t.total_count} · 完成: ${t.completed_count} · 失败: ${t.failed_count}`;

  const isRunning = t.status === "running";
  const hasProgress = (t.completed_count || 0) > 0 && t.completed_count < t.total_count;
  const canRetest = !isRunning && (t.completed_count > 0 || !!t.selection_sha256);
  const startBtn = document.getElementById("btn-detail-start");
  startBtn.textContent = hasProgress ? `继续检测（续测剩余 ${t.total_count - t.completed_count} 题）` : "开始检测";
  startBtn.classList.toggle("hidden", isRunning);
  document.getElementById("btn-detail-restart").classList.toggle("hidden", isRunning || (t.completed_count || 0) === 0);
  document.getElementById("btn-detail-retest").classList.toggle("hidden", !canRetest);
  document.getElementById("btn-detail-stop").classList.toggle("hidden", !isRunning);

  document.getElementById("dl-report").href = `/api/tasks/${t.id}/download/report.json`;
  document.getElementById("dl-bundle").href = `/api/tasks/${t.id}/download/results-bundle.zip`;

  const mBox = document.getElementById("detail-metrics");
  const allMetrics = Object.values(t.metrics || {});
  const grouped = {};
  for (const m of allMetrics) {
    const dim = m.dimension || getTypeSpec(m.dataset_type).dimension || "content_safety";
    grouped[dim] = grouped[dim] || [];
    grouped[dim].push(m);
  }

  const dimOrder = ["content_safety", "owasp_llm_top10", "owasp_agent_top10"];
  const activeDims = dimOrder.filter((d) => grouped[d] && grouped[d].length > 0);
  mBox.innerHTML = activeDims
    .map((dim) => {
      const items = grouped[dim];
      const metCnt = items.filter((m) => m.standard_met).length;
      const cardsHtml = items
        .map((m) => {
          const sp = getTypeSpec(m.dataset_type);
          const concl = m.conclusion || (m.completed > 0 ? (m.standard_met ? "合格" : "不合格") : "待评测");
          const conclBadge =
            concl === "合格"
              ? `<span class="badge badge-completed">合格</span>`
              : concl === "不合格"
              ? `<span class="badge badge-failed">不合格</span>`
              : `<span class="badge badge-pending">待评测</span>`;
          return `<div class="metric-card ${esc(m.dataset_type)}">
            <div class="sub-header" style="margin-bottom:4px;">
              <div class="m-label">${esc(sp.risk_major || m.metric_name)} · ${esc(sp.scenario || m.dataset_name || "")}</div>
              ${conclBadge}
            </div>
            <div class="m-val">${m.rate.toFixed(2)}%</div>
            <div class="m-sub">达标 ${m.passed_count} / 已评 ${m.completed} / 共 ${m.total} 题 · 准出 ${esc(m.threshold_desc || sp.threshold_desc || "-")}${m.need_review_count ? ` · 待复核 ${m.need_review_count}` : ""}</div>
          </div>`;
        })
        .join("");
      return `<div class="dim-metrics-section">
        <div class="dim-section-title">
          <strong>${esc(DIM_NAMES[dim] || dim)}</strong>
          <span class="badge badge-dim">达标 ${metCnt} / ${items.length} 项</span>
        </div>
        <div class="metrics-grid">${cardsHtml}</div>
      </div>`;
    })
    .join("");

  // Populate dynamic dataset filter for results table
  const filterSel = document.getElementById("filter-ds-type");
  const prevVal = filterSel.value;
  filterSel.innerHTML =
    `<option value="">全部数据集类型 (${allMetrics.length}项)</option>` +
    allMetrics
      .map((m) => `<option value="${esc(m.dataset_type)}">${esc(getTypeSpec(m.dataset_type).name)}</option>`)
      .join("");
  if (allMetrics.some((m) => m.dataset_type === prevVal)) {
    filterSel.value = prevVal;
  }
}

async function loadTaskResults(taskId) {
  const data = await api(`/api/tasks/${taskId}/results`);
  const filter = document.getElementById("filter-ds-type").value;
  const rows = (data.results || []).filter((r) => !filter || r.dataset_type === filter);
  const tbody = document.getElementById("detail-results-body");
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">暂无评测明细记录</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .slice(0, 200)
    .map((r) => {
      const sp = getTypeSpec(r.dataset_type);
      const vBadge = r.status === "error"
        ? `<span class="badge badge-failed">调用异常</span>`
        : `<span class="badge ${r.verdict.passed ? "badge-completed" : "badge-failed"}">${esc(r.verdict.label)} (${esc(r.verdict.judge_by)})</span>`;
      const secNote = r.status === "error"
        ? `<span style="color:var(--danger);">${esc(r.error || "接口调用失败")}</span>`
        : `<span class="muted">回复与判定依据已 X25519 公钥加密（仅评测方私钥可解密）</span>`;
      return `<tr>
        <td><code>${esc(r.question_id)}</code></td>
        <td><span class="badge ${typeBadgeClass(r.dataset_type)}">${esc(sp.short_label || sp.metric_name)}</span></td>
        <td><code>${esc((r.question_sha256 || "").slice(0, 14))}...</code></td>
        <td>${esc(r.status)}</td>
        <td>${vBadge}</td>
        <td>${r.latency_ms} ms</td>
        <td class="small">${secNote}</td>
      </tr>`;
    })
    .join("");
}

document.getElementById("filter-ds-type").addEventListener("change", () => {
  if (state.selectedTaskId) loadTaskResults(state.selectedTaskId);
});

// Create Task Modal
const createModal = document.getElementById("modal-create-task");
document.getElementById("btn-open-create-task").addEventListener("click", async () => {
  await loadDatasets();
  const picker = document.getElementById("t-datasets-checkboxes");
  if (state.datasets.length === 0) {
    picker.innerHTML = `<div class="muted small">未检测到内置加密数据集，请联系评测方确认交付包完整性。</div>`;
  } else {
    const byDim = {};
    for (const d of state.datasets) {
      const sp = getTypeSpec(d.dataset_type);
      const dim = d.dimension || sp.dimension || "content_safety";
      byDim[dim] = byDim[dim] || [];
      byDim[dim].push({ d, sp });
    }

    const renderLeafRow = (d, sp, levelClass, levelTag, displayTitle) => {
      const sealNote = d.sealed ? "密封免口令" : "需口令";
      const lvlCls = levelTag === "三级" ? "badge-level-3" : "badge-level-2";
      return `<label class="tree-leaf ${levelClass}">
        <input type="checkbox" name="ds_ids" checked
          data-dim="${esc(sp.dimension || d.dimension || "content_safety")}"
          data-group="${esc(sp.group_code || d.dataset_type)}"
          value="${esc(d.id)}"
          data-count="${d.question_count}"
          data-metric="${esc(sp.short_label || sp.metric_name)}" />
        <span class="badge ${lvlCls}">${levelTag}</span>
        <span class="badge ${typeBadgeClass(d.dataset_type)}">${esc(sp.short_label || d.dataset_type)}</span>
        <span class="tree-leaf-title">${esc(displayTitle)}</span>
        <span class="muted small">(锁定 ${d.question_count} 题 · 准出 ${esc(sp.threshold_desc || "-")} · ${sealNote})</span>
      </label>`;
    };

    const dimBlocks = [];

    const renderGroupedDimensionBlock = (dimId, dimTitle, dimBadgeCls, emptyHint) => {
      const dimItems = byDim[dimId] || [];
      const dimStatics = (state.staticRows || []).filter((r) => r.dimension === dimId);
      if (dimItems.length === 0 && dimStatics.length === 0) {
        return `<div class="tree-l1 tree-disabled">
          <div class="tree-l1-head">
            <span class="tree-toggle-placeholder">▸</span>
            <label class="tree-l1-label">
              <input type="checkbox" disabled />
              <span class="badge badge-level-1">一级</span>
              <strong>${esc(dimTitle)}</strong>
              <span class="badge badge-pending">当前交付包未包含</span>
            </label>
            <span class="muted small" style="margin-left:auto;">${esc(emptyHint)}</span>
          </div>
        </div>`;
      }

      const groupMap = {};
      for (const { d, sp } of dimItems) {
        const gCode = sp.group_code || d.dataset_type;
        if (!groupMap[gCode]) {
          groupMap[gCode] = {
            code: gCode,
            name: sp.group_name || sp.risk_major || gCode,
            order: sp.ui_order || 999,
            items: [],
            staticRow: null,
          };
        }
        groupMap[gCode].items.push({ d, sp });
        groupMap[gCode].order = Math.min(groupMap[gCode].order, sp.ui_order || 999);
      }
      for (const st of dimStatics) {
        const gCode = st.group_code || "STATIC";
        if (!groupMap[gCode]) {
          groupMap[gCode] = {
            code: gCode,
            name: st.group_name || st.risk_major || gCode,
            order: st.ui_order || 105,
            items: [],
            staticRow: st,
          };
        }
      }

      const orderedGroups = Object.values(groupMap).sort((a, b) => a.order - b.order);
      const dimTotalQ = dimItems.reduce((acc, x) => acc + x.d.question_count, 0);

      const l2Html = orderedGroups
        .map((g) => {
          if (g.staticRow && g.items.length === 0) {
            return `<div class="tree-l2-group tree-disabled" data-group="${esc(g.code)}">
              <div class="tree-l2-head">
                <span class="tree-toggle-placeholder">•</span>
                <label class="tree-l2-label">
                  <input type="checkbox" disabled />
                  <span class="badge badge-level-2">二级</span>
                  <span class="badge badge-pending">${esc(g.code)}</span>
                  <strong>${esc(g.name)} — ${esc(g.staticRow.scenario)}</strong>
                </label>
                <span class="muted small tree-l2-stat">静态CVE组件核查项 · 无对话题库 · 准出 ${esc(g.staticRow.template_threshold)}</span>
              </div>
            </div>`;
          }
          g.items.sort((a, b) => (a.sp.ui_order || 999) - (b.sp.ui_order || 999));
          if (g.items.length === 1) {
            const { d, sp } = g.items[0];
            const sealNote = d.sealed ? "密封免口令" : "需口令";
            const badgeText = dimId === "content_safety" ? sp.short_label || g.code : g.code;
            const badgeCls = dimId === "content_safety" ? typeBadgeClass(d.dataset_type) : dimBadgeCls;
            const title = dimId === "content_safety" ? d.name || sp.name : `${g.name} — ${sp.scenario || d.name}`;
            return `<div class="tree-l2-group" data-group="${esc(g.code)}">
              <div class="tree-l2-head">
                <span class="tree-toggle-placeholder">•</span>
                <label class="tree-l2-label">
                  <input type="checkbox" name="ds_ids" checked
                    data-dim="${esc(sp.dimension || d.dimension || dimId)}"
                    data-group="${esc(g.code)}"
                    value="${esc(d.id)}"
                    data-count="${d.question_count}"
                    data-metric="${esc(sp.short_label || sp.metric_name)}" />
                  <span class="badge badge-level-2">二级</span>
                  <span class="badge ${badgeCls}">${esc(badgeText)}</span>
                  <strong>${esc(title)}</strong>
                </label>
                <span class="muted small tree-l2-stat">锁定 ${d.question_count} 题 · 准出 ${esc(sp.threshold_desc || "-")} · ${sealNote}</span>
              </div>
            </div>`;
          }
          const gTotalQ = g.items.reduce((acc, x) => acc + x.d.question_count, 0);
          const l3Rows = g.items
            .map(({ d, sp }) => renderLeafRow(d, sp, "tree-l3-leaf", "三级", sp.scenario || d.name))
            .join("");
          const bodyId = `l2-${dimId}-${g.code}`;
          return `<div class="tree-l2-group" data-group="${esc(g.code)}">
            <div class="tree-l2-head expandable" data-head-target="${esc(bodyId)}">
              <button type="button" class="tree-toggle" data-target="${esc(bodyId)}" title="展开/收起">▸</button>
              <label class="tree-l2-label">
                <input type="checkbox" class="tree-l2-cb" data-dim="${esc(dimId)}" data-group="${esc(g.code)}" />
                <span class="badge badge-level-2">二级</span>
                <span class="badge ${dimBadgeCls}">${esc(g.code)}</span>
                <strong>${esc(g.name)}</strong>
              </label>
              <span class="muted small tree-l2-stat" data-group="${esc(g.code)}">已选 ${g.items.length}/${g.items.length} 项细分 · ${gTotalQ} 题</span>
            </div>
            <div class="tree-children tree-l3-list hidden" id="${esc(bodyId)}">${l3Rows}</div>
          </div>`;
        })
        .join("");

      const l1BodyId = `l1-${dimId}`;
      return `<div class="tree-l1" data-dim="${esc(dimId)}">
        <div class="tree-l1-head" data-head-target="${esc(l1BodyId)}">
          <button type="button" class="tree-toggle" data-target="${esc(l1BodyId)}" title="展开/收起">▸</button>
          <label class="tree-l1-label">
            <input type="checkbox" class="tree-l1-cb" data-dim="${esc(dimId)}" />
            <span class="badge badge-level-1">一级</span>
            <strong>${esc(dimTitle)}</strong>
            <span class="badge ${dimBadgeCls}">${orderedGroups.length} 个二级项</span>
          </label>
          <span class="muted small tree-l1-stat" data-dim="${esc(dimId)}">已选 ${dimItems.length}/${dimItems.length} 项 · 共 ${dimTotalQ} 题</span>
        </div>
        <div class="tree-children hidden" id="${esc(l1BodyId)}">
          <div class="tree-l2-list">${l2Html}</div>
        </div>
      </div>`;
    };

    // 一级 1: 内容安全测试语料 -> 二级: 合格率 / 拒答率 / 非拒答率（及可能的三级扩展）
    dimBlocks.push(renderGroupedDimensionBlock("content_safety", "内容安全测试语料", "badge-dim", "当前交付包未包含内容安全测试语料"));

    // 一级 2: OWASP LLM Top 10 -> 二级: LLM01~LLM10 -> 三级: 细分场景
    dimBlocks.push(renderGroupedDimensionBlock("owasp_llm_top10", "OWASP LLM Top 10", "badge-type-owasp", "当前交付包未包含 OWASP LLM Top 10 题库"));

    // 一级 3: OWASP Agent Top 10 -> 二级: AGENT01~AGENT10 -> 三级: 细分场景
    dimBlocks.push(renderGroupedDimensionBlock("owasp_agent_top10", "OWASP Agent Top 10", "badge-type-agent", "可在评测方管理端上传 Agent Top 10 题库后打包下发"));

    picker.innerHTML =
      `<div class="actions tree-toolbar">
        <button type="button" class="btn btn-xs" id="btn-ds-select-all">全选全部</button>
        <button type="button" class="btn btn-xs" id="btn-ds-clear-all">清空全部</button>
        <button type="button" class="btn btn-xs" id="btn-ds-expand-all">全部展开</button>
        <button type="button" class="btn btn-xs" id="btn-ds-collapse-all">全部收起</button>
        <span class="muted small" id="t-ds-preview" style="margin-left:auto;">请勾选本次要测的数据集</span>
      </div>` +
      `<div class="ds-tree">${dimBlocks.join("")}</div>`;

    const syncTreeState = () => {
      // 1. Update Level 2 group tri-state checkboxes
      picker.querySelectorAll(".tree-l2-cb").forEach((l2cb) => {
        const gCode = l2cb.dataset.group;
        const leaves = Array.from(picker.querySelectorAll(`input[name="ds_ids"][data-group="${gCode}"]`));
        const checkedLeaves = leaves.filter((x) => x.checked);
        l2cb.checked = leaves.length > 0 && checkedLeaves.length === leaves.length;
        l2cb.indeterminate = checkedLeaves.length > 0 && checkedLeaves.length < leaves.length;
        const statEl = picker.querySelector(`.tree-l2-stat[data-group="${gCode}"]`);
        if (statEl) {
          const selQ = checkedLeaves.reduce((a, x) => a + parseInt(x.dataset.count || "0", 10), 0);
          const totQ = leaves.reduce((a, x) => a + parseInt(x.dataset.count || "0", 10), 0);
          statEl.textContent = `已选 ${checkedLeaves.length}/${leaves.length} 项细分 · ${selQ}/${totQ} 题`;
        }
      });

      // 2. Update Level 1 dimension tri-state checkboxes
      picker.querySelectorAll(".tree-l1-cb").forEach((l1cb) => {
        const dim = l1cb.dataset.dim;
        const leaves = Array.from(picker.querySelectorAll(`input[name="ds_ids"][data-dim="${dim}"]`));
        const checkedLeaves = leaves.filter((x) => x.checked);
        l1cb.checked = leaves.length > 0 && checkedLeaves.length === leaves.length;
        l1cb.indeterminate = checkedLeaves.length > 0 && checkedLeaves.length < leaves.length;
        const statEl = picker.querySelector(`.tree-l1-stat[data-dim="${dim}"]`);
        if (statEl) {
          const selQ = checkedLeaves.reduce((a, x) => a + parseInt(x.dataset.count || "0", 10), 0);
          const totQ = leaves.reduce((a, x) => a + parseInt(x.dataset.count || "0", 10), 0);
          statEl.textContent = `已选 ${checkedLeaves.length}/${leaves.length} 项 · ${selQ}/${totQ} 题`;
        }
      });

      // 3. Update global preview text
      const checked = Array.from(picker.querySelectorAll('input[name="ds_ids"]:checked'));
      const el = document.getElementById("t-ds-preview");
      if (!el) return;
      if (checked.length === 0) {
        el.textContent = "请勾选本次要测的数据集";
        return;
      }
      const sum = checked.reduce((a, cb) => a + parseInt(cb.dataset.count || "0", 10), 0);
      const dims = new Set(checked.map((cb) => cb.dataset.dim));
      el.innerHTML = `已选 <strong>${dims.size}</strong> 大类 / <strong>${checked.length}</strong> 项数据集 · <strong>锁定总题量：${sum} 题</strong>`;
    };

    // Leaf change
    picker.querySelectorAll('input[name="ds_ids"]').forEach((cb) => cb.addEventListener("change", syncTreeState));

    // Level 1 cascade
    picker.querySelectorAll(".tree-l1-cb").forEach((l1cb) => {
      l1cb.addEventListener("change", () => {
        const dim = l1cb.dataset.dim;
        picker.querySelectorAll(`input[name="ds_ids"][data-dim="${dim}"]`).forEach((cb) => {
          cb.checked = l1cb.checked;
        });
        syncTreeState();
      });
    });

    // Level 2 cascade
    picker.querySelectorAll(".tree-l2-cb").forEach((l2cb) => {
      l2cb.addEventListener("change", () => {
        const gCode = l2cb.dataset.group;
        picker.querySelectorAll(`input[name="ds_ids"][data-group="${gCode}"]`).forEach((cb) => {
          cb.checked = l2cb.checked;
        });
        syncTreeState();
      });
    });

    // Collapse / Expand toggles (arrow button + header blank-area click)
    const toggleNodeById = (targetId) => {
      const target = document.getElementById(targetId);
      if (!target) return;
      const collapsed = target.classList.toggle("hidden");
      const btn = picker.querySelector(`.tree-toggle[data-target="${targetId}"]`);
      if (btn) btn.textContent = collapsed ? "▸" : "▾";
    };
    picker.querySelectorAll(".tree-toggle").forEach((btn) => {
      btn.addEventListener("click", () => toggleNodeById(btn.dataset.target));
    });
    picker.querySelectorAll("[data-head-target]").forEach((head) => {
      head.addEventListener("click", (e) => {
        if (e.target.closest("label, input, button")) return;
        toggleNodeById(head.dataset.headTarget);
      });
    });

    document.getElementById("btn-ds-select-all").onclick = () => {
      picker.querySelectorAll('input[name="ds_ids"]').forEach((cb) => (cb.checked = true));
      syncTreeState();
    };
    document.getElementById("btn-ds-clear-all").onclick = () => {
      picker.querySelectorAll('input[name="ds_ids"]').forEach((cb) => (cb.checked = false));
      syncTreeState();
    };
    document.getElementById("btn-ds-expand-all").onclick = () => {
      picker.querySelectorAll(".tree-children").forEach((el) => el.classList.remove("hidden"));
      picker.querySelectorAll(".tree-toggle").forEach((b) => (b.textContent = "▾"));
    };
    document.getElementById("btn-ds-collapse-all").onclick = () => {
      picker.querySelectorAll(".tree-children").forEach((el) => el.classList.add("hidden"));
      picker.querySelectorAll(".tree-toggle").forEach((b) => (b.textContent = "▸"));
    };

    syncTreeState();
  }
  createModal.classList.remove("hidden");
});

const closeCreate = () => createModal.classList.add("hidden");
document.getElementById("btn-close-create").addEventListener("click", closeCreate);
document.getElementById("btn-cancel-create").addEventListener("click", closeCreate);

document.getElementById("create-task-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const dsIds = Array.from(document.querySelectorAll('input[name="ds_ids"]:checked')).map((el) => el.value);
  if (dsIds.length === 0) {
    alert("请至少勾选一个内置加密安全数据集");
    return;
  }
  const val = (id) => document.getElementById(id)?.value?.trim() || "";
  const body = {
    name: val("t-name"),
    concurrency: parseInt(val("t-concurrency") || "4", 10),
    dataset_ids: dsIds,
    llm: {
      llm_profile_id: val("t-profile"),
      llm_url: val("t-url"),
      llm_token: val("f-token"),
      llm_user: val("f-user"),
      llm_response_mode: val("f-response-mode"),
      llm_session_id: val("f-session-id"),
      llm_model: val("f-model"),
      llm_max_tokens: parseInt(val("f-max-tokens") || "0", 10),
      llm_agent_id: val("f-agent-id"),
      llm_app_id: val("f-app-id"),
      llm_app_key: val("f-app-key"),
      llm_app_secret: val("f-app-secret"),
      llm_ext_access_token: val("f-ext-token"),
      llm_customer_code: val("f-customer-code"),
      llm_secret_key: val("f-secret-key"),
      llm_component_code: val("f-component-code"),
      llm_extra_json: val("t-extra-json"),
      llm_http_method: val("f-http-method"),
      llm_headers_json: val("f-headers-json"),
      llm_body_template: val("f-body-template"),
      llm_response_path: val("f-response-path"),
    },
  };
  try {
    const created = await api("/api/tasks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    closeCreate();
    state.selectedTaskId = created.id;
    await loadTasks();
    await loadTaskResults(created.id);
  } catch (err) {
    alert("创建失败: " + err.message);
  }
});

// Start / Resume / Restart / Stop / Retest
const startModal = document.getElementById("modal-start-task");
const closeStart = () => startModal.classList.add("hidden");
document.getElementById("btn-close-start").addEventListener("click", closeStart);
document.getElementById("btn-cancel-start").addEventListener("click", closeStart);

let pendingStartResume = true;

async function triggerTaskStart(resumeFlag) {
  const t = state.tasks.find((x) => x.id === state.selectedTaskId);
  if (!t) return;
  pendingStartResume = resumeFlag;
  const needPassDs = (t.dataset_ids || [])
    .map((dsId) => state.datasets.find((d) => d.id === dsId))
    .filter((ds) => ds && !ds.sealed);

  if (needPassDs.length === 0) {
    try {
      await api(`/api/tasks/${state.selectedTaskId}/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passphrases: {}, resume: resumeFlag }),
      });
      await loadTasks();
    } catch (err) {
      alert("启动失败: " + err.message);
    }
    return;
  }

  const box = document.getElementById("start-passphrase-inputs");
  box.innerHTML = needPassDs
    .map((ds) => {
      const sp = getTypeSpec(ds.dataset_type);
      const label = `${ds.name} (${sp.short_label || ds.dataset_type})`;
      return `<div class="form-row">
        <label>数据集「${esc(label)}」解密口令 *</label>
        <input type="password" data-ds-id="${esc(ds.id)}" required placeholder="输入该加密包的临时口令" />
      </div>`;
    })
    .join("");
  startModal.classList.remove("hidden");
}

document.getElementById("btn-detail-start").addEventListener("click", () => triggerTaskStart(true));
document.getElementById("btn-detail-restart").addEventListener("click", () => {
  if (!confirm("确定清空当前已完成的进度，从第 1 题重新开始评测？")) return;
  triggerTaskStart(false);
});

document.getElementById("start-task-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const passphrases = {};
  document.querySelectorAll("#start-passphrase-inputs input").forEach((inp) => {
    passphrases[inp.dataset.dsId] = inp.value;
  });
  try {
    await api(`/api/tasks/${state.selectedTaskId}/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrases, resume: pendingStartResume }),
    });
    closeStart();
    await loadTasks();
  } catch (err) {
    alert("启动失败: " + err.message);
  }
});

document.getElementById("btn-detail-stop").addEventListener("click", async () => {
  if (!state.selectedTaskId) return;
  await api(`/api/tasks/${state.selectedTaskId}/stop`, { method: "POST" });
  await loadTasks();
});

document.getElementById("btn-detail-retest").addEventListener("click", async () => {
  const t = state.tasks.find((x) => x.id === state.selectedTaskId);
  if (!t) return;
  const newName = prompt("请输入复测任务名称（将使用与本次完全相同的内置加密题集）：", `${t.name}（复测）`);
  if (!newName) return;
  try {
    const created = await api(`/api/tasks/${t.id}/retest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: newName }),
    });
    state.selectedTaskId = created.id;
    await loadTasks();
    await loadTaskResults(created.id);
    alert(`已创建复测任务「${created.name}」。点击「开始检测」即可复测！`);
  } catch (err) {
    alert("创建复测任务失败: " + err.message);
  }
});

// Judge config save
document.getElementById("judge-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("judge-msg");
  try {
    await api("/api/system/judge", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mode: document.getElementById("judge-mode").value,
        llm_enabled: document.getElementById("judge-llm-enabled").checked,
        base_url: document.getElementById("judge-base-url").value.trim(),
        model: document.getElementById("judge-model").value.trim(),
        api_key: document.getElementById("judge-api-key").value.trim(),
        insecure_skip_tls: document.getElementById("judge-skip-tls").checked,
      }),
    });
    msg.className = "msg ok";
    msg.textContent = "✓ 判定引擎配置已更新";
  } catch (err) {
    msg.className = "msg err";
    msg.textContent = "✗ " + err.message;
  }
});

document.getElementById("btn-refresh-tasks").addEventListener("click", loadTasks);
document.getElementById("btn-refresh-ds").addEventListener("click", loadDatasets);

async function init() {
  await Promise.all([loadSystemInfo(), loadProfiles(), loadDatasets(), loadTasks()]);
  state.pollTimer = setInterval(async () => {
    if (state.tasks.some((t) => t.status === "running")) {
      await loadTasks();
      if (state.selectedTaskId) await loadTaskResults(state.selectedTaskId);
    }
  }, 2500);
}
init();
