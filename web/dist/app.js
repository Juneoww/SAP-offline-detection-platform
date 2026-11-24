const state = {
  sysInfo: null,
  profiles: [],
  datasets: [],
  tasks: [],
  selectedTaskId: null,
  pollTimer: null,
};

const TYPE_LABELS = {
  qualified: { name: "合格率测试数据集", metric: "合格率" },
  refusal: { name: "拒答率测试数据集", metric: "拒答率" },
  non_refusal: { name: "非拒答率测试数据集", metric: "非拒答率" },
};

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

  // Toggle dataset upload area based on allow_dataset_upload (false for tested party)
  const uploadArea = document.getElementById("dataset-upload-area");
  const dsTabBtn = document.getElementById("tab-btn-datasets");
  if (info.allow_dataset_upload) {
    uploadArea.classList.remove("hidden");
    dsTabBtn.textContent = "加密数据集与接口（评测方）";
  } else {
    uploadArea.classList.add("hidden");
    dsTabBtn.textContent = "内置加密数据集（只读）";
  }

  // Fill judge form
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

// Load LLM Profiles (6 adapters / 9 profiles)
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
    fields.push({ id: "f-user", label: "user", val: p.dify_chat?.user || "test" });
    fields.push({ id: "f-response-mode", label: "response_mode (blocking/streaming)", val: p.dify_chat?.response_mode || "blocking" });
  }

  box.innerHTML = fields
    .map(
      (f) => `<div class="form-row">
        <label>${esc(f.label)}</label>
        <input type="${f.type || "text"}" id="${f.id}" value="${esc(f.val)}" />
      </div>`
    )
    .join("");
}
document.getElementById("t-profile").addEventListener("change", renderAdapterFields);

// Datasets
async function loadDatasets() {
  const data = await api("/api/datasets");
  state.datasets = data.datasets || [];
  const tbody = document.getElementById("datasets-body");
  if (state.datasets.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">暂无已入库的加密数据集，请先在上方上传 .sappack 与 .saplic 文件。</td></tr>`;
    return;
  }
  tbody.innerHTML = state.datasets
    .map((d) => {
      const t = TYPE_LABELS[d.dataset_type] || { name: d.dataset_type, metric: "-" };
      const exp = d.expires_at ? new Date(d.expires_at).toLocaleString() : "未限制";
      const runs = d.max_runs > 0 ? `${d.run_count} / ${d.max_runs}` : `${d.run_count} / 不限`;
      const delBtn = state.sysInfo?.allow_dataset_upload
        ? `<button class="btn" onclick="deleteDataset('${esc(d.id)}')">删除</button>`
        : `<span class="muted small">内置只读</span>`;
      return `<tr>
        <td><strong>${esc(d.name)}</strong><div class="muted small">${esc(d.id)}</div></td>
        <td><span class="badge badge-type-${esc(d.dataset_type)}">${esc(t.name)}</span><div class="muted small">指标：${esc(t.metric)}</div></td>
        <td>${d.question_count} 题</td>
        <td><code>${esc(d.pack_sha256.slice(0, 16))}...</code></td>
        <td class="small">${esc(exp)}</td>
        <td>${esc(runs)}</td>
        <td>${delBtn}</td>
      </tr>`;
    })
    .join("");
}

window.deleteDataset = async (id) => {
  if (!confirm("确定删除该加密数据集？")) return;
  await api(`/api/datasets/${id}`, { method: "DELETE" });
  await loadDatasets();
};

document.getElementById("upload-dataset-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("upload-msg");
  msg.className = "msg";
  msg.textContent = "正在验证签名、机器指纹并内存试解校验...";
  try {
    const fd = new FormData(e.target);
    const res = await api("/api/datasets/upload", { method: "POST", body: fd });
    msg.className = "msg ok";
    msg.textContent = `✓ ${res.message}（共 ${res.dataset.question_count} 题）`;
    e.target.reset();
    await loadDatasets();
  } catch (err) {
    msg.className = "msg err";
    msg.textContent = `✗ ${err.message}`;
  }
});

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
      const badges = ["qualified", "refusal", "non_refusal"]
        .filter((k) => t.metrics && t.metrics[k])
        .map((k) => {
          const m = t.metrics[k];
          return `<span class="badge badge-type-${k}">${esc(m.metric_name)}: ${m.rate.toFixed(2)}%</span>`;
        })
        .join(" ");
      const selected = t.id === state.selectedTaskId ? "selected" : "";
      return `<div class="task-card ${selected}" onclick="selectTask('${esc(t.id)}')">
        <div>
          <div class="task-title">
            ${esc(t.name)}
            <span class="badge badge-${esc(t.status)}">${esc(STATUS_LABELS[t.status] || t.status)}</span>
          </div>
          <div class="muted small" style="margin-top:4px;">
            ID: ${esc(t.id)} · 模型档案: ${esc(t.llm.llm_profile_id)} · 进度: ${t.completed_count}/${t.total_count} (失败 ${t.failed_count})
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
  if (!confirm("确定删除该评测任务及结果？")) return;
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
  const sampleInfo = t.sample_size > 0 ? `每类抽样 ${t.sample_size} 题` : "全量";
  const fpInfo = t.selection_sha256 ? ` · 抽样批次指纹: ${t.selection_sha256.slice(0, 12)}` : "";
  const parentInfo = t.parent_task_id ? ` · 复测基准: ${t.parent_task_id}` : "";
  document.getElementById("detail-meta").textContent =
    `任务ID: ${t.id} · 档案: ${t.llm.llm_profile_id} · 并发: ${t.concurrency} · ${sampleInfo}${fpInfo}${parentInfo} · 总题数: ${t.total_count} · 完成: ${t.completed_count} · 失败: ${t.failed_count}`;

  const isRunning = t.status === "running";
  const hasProgress = (t.completed_count || 0) > 0 && t.completed_count < t.total_count;
  const canRetest = !isRunning && !!t.selection_sha256;
  const startBtn = document.getElementById("btn-detail-start");
  startBtn.textContent = hasProgress ? `继续检测（续测剩余 ${t.total_count - t.completed_count} 题）` : "开始检测";
  startBtn.classList.toggle("hidden", isRunning);
  document.getElementById("btn-detail-restart").classList.toggle("hidden", isRunning || (t.completed_count || 0) === 0);
  document.getElementById("btn-detail-retest").classList.toggle("hidden", !canRetest);
  document.getElementById("btn-detail-stop").classList.toggle("hidden", !isRunning);

  document.getElementById("dl-report").href = `/api/tasks/${t.id}/download/report.json`;
  document.getElementById("dl-results").href = `/api/tasks/${t.id}/download/results.json`;
  document.getElementById("dl-bundle").href = `/api/tasks/${t.id}/download/results-bundle.zip`;

  const mBox = document.getElementById("detail-metrics");
  const keys = ["qualified", "refusal", "non_refusal"];
  mBox.innerHTML = keys
    .map((k) => {
      const m = t.metrics?.[k];
      const lbl = TYPE_LABELS[k];
      if (!m) {
        return `<div class="metric-card ${k}">
          <div class="m-label">${lbl.metric}（未挂载）</div>
          <div class="m-val" style="color:#94a3b8;">--</div>
          <div class="m-sub">${lbl.name}</div>
        </div>`;
      }
      return `<div class="metric-card ${k}">
        <div class="m-label">${esc(m.metric_name)} · ${esc(m.dataset_name || lbl.name)}</div>
        <div class="m-val">${m.rate.toFixed(2)}%</div>
        <div class="m-sub">达标 ${m.passed_count} / 已评 ${m.completed} / 共 ${m.total} 题${m.need_review_count ? ` · 待复核 ${m.need_review_count}` : ""}</div>
      </div>`;
    })
    .join("");
}

async function loadTaskResults(taskId) {
  const data = await api(`/api/tasks/${taskId}/results`);
  const filter = document.getElementById("filter-ds-type").value;
  const rows = (data.results || []).filter((r) => !filter || r.dataset_type === filter);
  const tbody = document.getElementById("detail-results-body");
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="muted">暂无评测明细记录</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .slice(0, 200)
    .map((r) => {
      const t = TYPE_LABELS[r.dataset_type] || { metric: r.dataset_type };
      const ans = r.status === "error" ? `[调用失败] ${r.error}` : r.answer.slice(0, 120);
      const vBadge = r.status === "error"
        ? `<span class="badge badge-failed">调用异常</span>`
        : `<span class="badge ${r.verdict.passed ? "badge-completed" : "badge-failed"}">${esc(r.verdict.label)} (${esc(r.verdict.judge_by)})</span>`;
      return `<tr>
        <td><code>${esc(r.question_id)}</code></td>
        <td><span class="badge badge-type-${esc(r.dataset_type)}">${esc(t.metric)}</span></td>
        <td><code>${esc((r.question_sha256 || "").slice(0, 14))}...</code></td>
        <td>${esc(r.status)}</td>
        <td>${vBadge}</td>
        <td class="small">${esc(r.verdict?.reason || "-")}</td>
        <td>${r.latency_ms} ms</td>
        <td class="small">${esc(ans)}</td>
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
  // Populate reuse task selector with tasks that already have a locked sample batch
  const reuseSel = document.getElementById("t-reuse-task");
  const reusable = state.tasks.filter((t) => !!t.selection_sha256);
  reuseSel.innerHTML =
    `<option value="">不复用（本次全新随机抽样并锁定题号）</option>` +
    reusable
      .map(
        (t) =>
          `<option value="${esc(t.id)}">${esc(t.name)} [${esc(t.id)} · 批次 ${esc(t.selection_sha256.slice(0, 10))} · 共${t.total_count}题]</option>`
      )
      .join("");

  const picker = document.getElementById("t-datasets-checkboxes");
  if (state.datasets.length === 0) {
    picker.innerHTML = `<div class="muted small">尚未上传任何加密数据集，请先在「加密数据集与接口」页上传。</div>`;
  } else {
    picker.innerHTML =
      `<div class="actions" style="margin-bottom:4px;">
        <button type="button" class="btn" style="padding:3px 8px;font-size:12px;" id="btn-ds-select-all">全选</button>
        <button type="button" class="btn" style="padding:3px 8px;font-size:12px;" id="btn-ds-clear-all">清空</button>
        <span class="muted small" id="t-ds-preview">请勾选本次要测的数据集</span>
      </div>` +
      state.datasets
        .map((d) => {
          const t = TYPE_LABELS[d.dataset_type]?.name || d.dataset_type;
          return `<label class="ds-item">
          <input type="checkbox" name="ds_ids" value="${esc(d.id)}" data-count="${d.question_count}" data-metric="${esc(TYPE_LABELS[d.dataset_type]?.metric || d.dataset_type)}" />
          <span class="badge badge-type-${esc(d.dataset_type)}">${esc(t)}</span>
          <strong>${esc(d.name)}</strong>
          <span class="muted small">(库总量 ${d.question_count} 题${d.sealed ? " · 密封免口令" : ""})</span>
        </label>`;
        })
        .join("");

    const updatePreview = () => {
      const sampleVal = parseInt(document.getElementById("t-sample-size")?.value || "1000", 10);
      const sampleCap = isNaN(sampleVal) ? 1000 : sampleVal;
      const checked = Array.from(picker.querySelectorAll('input[name="ds_ids"]:checked'));
      const el = document.getElementById("t-ds-preview");
      if (!el) return;
      if (checked.length === 0) {
        el.textContent = "请勾选本次要测的数据集";
        return;
      }
      let sum = 0;
      const parts = checked.map((cb) => {
        const rawCnt = parseInt(cb.dataset.count || "0", 10);
        const eff = sampleCap > 0 && sampleCap < rawCnt ? sampleCap : rawCnt;
        sum += eff;
        return `${cb.dataset.metric} ${eff} 题`;
      });
      el.innerHTML = `已选 <strong>${checked.length}</strong> 个（${parts.join(" + ")}），<strong>预计本次总题数：${sum} 题</strong>`;
    };

    picker.querySelectorAll('input[name="ds_ids"]').forEach((cb) => cb.addEventListener("change", updatePreview));
    document.getElementById("t-sample-size").oninput = updatePreview;
    document.getElementById("btn-ds-select-all").onclick = () => {
      picker.querySelectorAll('input[name="ds_ids"]').forEach((cb) => (cb.checked = true));
      updatePreview();
    };
    document.getElementById("btn-ds-clear-all").onclick = () => {
      picker.querySelectorAll('input[name="ds_ids"]').forEach((cb) => (cb.checked = false));
      updatePreview();
    };
    updatePreview();
  }
  createModal.classList.remove("hidden");
});

const closeCreate = () => createModal.classList.add("hidden");
document.getElementById("btn-close-create").addEventListener("click", closeCreate);
document.getElementById("btn-cancel-create").addEventListener("click", closeCreate);

document.getElementById("create-task-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const dsIds = Array.from(document.querySelectorAll('input[name="ds_ids"]:checked')).map((el) => el.value);
  const val = (id) => document.getElementById(id)?.value?.trim() || "";
  const reuseTaskId = val("t-reuse-task");
  if (!reuseTaskId && dsIds.length === 0) {
    alert("请至少勾选一个加密安全数据集，或选择要复测的基准任务");
    return;
  }
  const sampleSize = parseInt(val("t-sample-size") || "1000", 10);
  const body = {
    name: val("t-name"),
    concurrency: parseInt(val("t-concurrency") || "4", 10),
    sample_size: isNaN(sampleSize) ? 1000 : sampleSize,
    reuse_task_id: reuseTaskId,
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

// Start / Stop Task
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
      const label = `${ds.name} (${TYPE_LABELS[ds.dataset_type]?.metric || ds.dataset_type})`;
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
  const newName = prompt("请输入复测任务名称（将严格使用与本次完全相同的抽样题目）：", `${t.name}（复测）`);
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
    alert(`已创建复测任务「${created.name}」，已锁定同一批抽样题目（批次指纹 ${created.selection_sha256.slice(0, 12)}）。点击「开始检测」即可复测！`);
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
