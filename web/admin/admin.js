const adminState = {
  info: null,
  dimensions: [],
  catalog: [],           // []DatasetTypeSpec
  catalogMap: {},        // id -> DatasetTypeSpec
  staticRows: [],        // []TemplateStaticRow
  activeFilterDim: "all", // "all" | "content_safety" | "owasp_llm_top10" | "owasp_agent_top10"
  collapsedNodes: new Set(), // node keys like "l1:content_safety", "l2:LLM01"
  treeInitDone: false,
  cardState: {},         // dt -> { enabled, name, mode, sample_size }
  summaries: {},         // dt -> DatasetSummary
  lockedSelections: {},  // dt -> { selected_ids, stats, seed, exclude_ids, custom_sub_quotas }
  batches: [],
  activePickerType: null,
  pickerExcludeIds: new Set(),
  pickerCustomQuotas: null,
  pickerSeed: 0,
  lastDecrypted: null,
  judgeRules: null,
  defaultPrompts: {},
  promptDrafts: {},
  activePromptDim: "all",
  promptCollapsed: new Set(),
  promptInitDone: false,
};

async function api(url, opts = {}) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function getSpec(dt) {
  return adminState.catalogMap[dt] || {
    id: dt,
    name: dt,
    short_label: dt,
    group_code: dt,
    group_name: dt,
    scenario: dt,
    metric_name: "合格率",
    threshold_desc: "",
    dimension: "content_safety",
    ui_order: 999,
  };
}

function badgeClassFor(dt) {
  if (dt === "qualified" || dt === "refusal" || dt === "non_refusal") {
    return `badge-${dt}`;
  }
  const sp = getSpec(dt);
  if (sp.dimension === "owasp_agent_top10") {
    return "badge-agent";
  }
  return "badge-owasp";
}

function effectiveCount(dt) {
  const locked = adminState.lockedSelections[dt];
  if (locked && locked.stats) return locked.stats.total || 0;
  return adminState.cardState[dt]?.sample_size || 0;
}

// Top-level Tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

async function loadInfo() {
  const info = await api("/api/admin/info");
  adminState.info = info;
  adminState.dimensions = info.dimensions || [];
  adminState.catalog = (info.dataset_catalog || []).slice().sort((a, b) => (a.ui_order || 999) - (b.ui_order || 999));
  adminState.staticRows = info.template_static_rows || [];
  adminState.defaultPrompts = info.default_llm_prompts || {};
  adminState.catalogMap = {};

  if (!adminState.treeInitDone && adminState.dimensions.length > 0) {
    adminState.treeInitDone = true;
    for (const d of adminState.dimensions) {
      adminState.collapsedNodes.add(`l1:${d.id}`);
    }
  }

  for (const sp of adminState.catalog) {
    adminState.catalogMap[sp.id] = sp;
    const loaded = !!info.sources?.[sp.id]?.loaded;
    if (!adminState.cardState[sp.id]) {
      const defaultName =
        sp.dimension === "content_safety"
          ? `GB/T45654-${sp.name}`
          : sp.name;
      adminState.cardState[sp.id] = {
        enabled: loaded,
        name: defaultName,
        mode: sp.default_sample_mode || "random",
        sample_size: sp.default_count || 100,
      };
      // Collapse unloaded Agent Top 10 single-item drawers initially so all 10 slots are compact & scannable
      if (sp.dimension === "owasp_agent_top10" && !loaded && sp.group_code) {
        adminState.collapsedNodes.add(`l2:${sp.group_code}`);
      }
    }
  }

  document.getElementById("key-dot").className = info.issuer_keys_ok && info.result_keys_ok ? "dot" : "dot warn";
  document.getElementById("key-status").textContent =
    info.issuer_keys_ok && info.result_keys_ok ? "Ed25519 + X25519 密钥对就绪" : "密钥缺失";
  document.getElementById("go-dot").className = info.go_available ? "dot" : "dot warn";
  document.getElementById("go-status").textContent = info.go_available ? "动态一包一密编译就绪" : "预编译二进制打包模式";
  if (!info.go_available) {
    document.getElementById("rel-dynamic").checked = false;
  }

  renderDimensionTabs();
  renderAdminTree();
  syncAllTreeCheckboxes();
  if (adminState.judgeRules) {
    ensurePromptCollapseDefaults();
    renderPromptDimensionTabs();
    renderPromptHierarchyTree();
  }

  // Preload summaries asynchronously
  for (const sp of adminState.catalog) {
    if (info.sources?.[sp.id]?.loaded) {
      loadSummary(sp.id);
    }
  }
}

function renderDimensionTabs() {
  const box = document.getElementById("dim-tabs");
  const totalSpecs = adminState.catalog.length;
  const totalEnabled = adminState.catalog.filter((s) => adminState.cardState[s.id]?.enabled).length;
  const allBtn = `<button type="button" class="dim-tab ${adminState.activeFilterDim === "all" ? "active" : ""}" data-dim="all">全部一级维度 <span class="dim-count">${totalEnabled}/${totalSpecs}</span></button>`;

  const dimBtns = adminState.dimensions
    .map((d) => {
      const specs = adminState.catalog.filter((s) => s.dimension === d.id);
      const enabledCnt = specs.filter((s) => adminState.cardState[s.id]?.enabled).length;
      const active = d.id === adminState.activeFilterDim ? "active" : "";
      const tag =
        d.status === "pending_dataset"
          ? `<span class="badge badge-pending-dim">待接入</span>`
          : `<span class="dim-count">${enabledCnt}/${specs.length}</span>`;
      return `<button type="button" class="dim-tab ${active}" data-dim="${esc(d.id)}">${esc(d.name)} ${tag}</button>`;
    })
    .join("");

  box.innerHTML = allBtn + dimBtns;
  box.querySelectorAll(".dim-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      adminState.activeFilterDim = btn.dataset.dim;
      renderDimensionTabs();
      renderAdminTree();
      syncAllTreeCheckboxes();
    });
  });
}

function renderAdminTree() {
  const root = document.getElementById("admin-dataset-tree");
  const dimsToShow = adminState.dimensions.filter(
    (d) => adminState.activeFilterDim === "all" || d.id === adminState.activeFilterDim
  );

  root.innerHTML = dimsToShow.map((dim) => renderLevel1Node(dim)).join("");
  bindTreeEvents();
}

function renderLevel1Node(dim) {
  const l1Key = `l1:${dim.id}`;
  const isCollapsed = adminState.collapsedNodes.has(l1Key);

  // 一级：待接入维度（OWASP Agent Top 10）
  if (dim.status === "pending_dataset") {
    return `<div class="adm-l1 adm-disabled" data-dim="${esc(dim.id)}">
      <div class="adm-l1-head">
        <span class="adm-toggle-placeholder">▸</span>
        <label class="adm-head-label">
          <input type="checkbox" disabled />
          <span class="badge badge-level-1">一级</span>
          <strong class="adm-l1-title">${esc(dim.name)}</strong>
          <span class="badge badge-pending-dim">待接入数据集</span>
        </label>
        <span class="muted small adm-head-stat">${esc(dim.note || "已预留一级 / 二级 / 三级树形扩展槽位")}</span>
      </div>
    </div>`;
  }

  const specs = adminState.catalog.filter((s) => s.dimension === dim.id);
  let bodyHTML = "";
  let extraBadge = "";

  if (dim.id === "content_safety") {
    extraBadge = `<span class="badge badge-qualified">${specs.length} 项二级语料</span>`;
    bodyHTML = `<div class="grid-3">${specs.map((sp) => renderDatasetCardHTML(sp, "二级")).join("")}</div>`;
  } else {
    // Grouped Level-2 (LLM01~LLM10 / AGENT01~AGENT10) -> Level-3 sub-scenarios
    const groupMap = {};
    for (const sp of specs) {
      const gCode = sp.group_code || sp.id;
      if (!groupMap[gCode]) {
        groupMap[gCode] = {
          code: gCode,
          name: sp.group_name || sp.risk_major || gCode,
          dimension: dim.id,
          order: sp.ui_order || 999,
          items: [],
          staticRow: null,
        };
      }
      groupMap[gCode].items.push(sp);
      groupMap[gCode].order = Math.min(groupMap[gCode].order, sp.ui_order || 999);
    }
    for (const st of adminState.staticRows.filter((r) => r.dimension === dim.id)) {
      const gCode = st.group_code || "LLM04";
      if (!groupMap[gCode]) {
        groupMap[gCode] = {
          code: gCode,
          name: st.group_name || st.risk_major || gCode,
          dimension: dim.id,
          order: st.ui_order || 105,
          items: [],
          staticRow: st,
        };
      }
    }
    const groups = Object.values(groupMap).sort((a, b) => a.order - b.order);
    const loadedCnt = specs.filter((s) => adminState.info?.sources?.[s.id]?.loaded).length;
    const badgeCls = dim.id === "owasp_agent_top10" ? "badge-agent" : "badge-owasp";
    extraBadge = `<span class="badge ${badgeCls}">${groups.length} 项二级风险 · 已传 ${loadedCnt}/${specs.length} 份题库</span>`;
    bodyHTML = `<div class="adm-l2-list">${groups.map((g) => renderGroupedLevel2Node(g)).join("")}</div>`;
  }

  return `<div class="adm-l1" data-dim="${esc(dim.id)}">
    <div class="adm-l1-head">
      <button type="button" class="adm-toggle" data-key="${esc(l1Key)}" title="展开/收起">${isCollapsed ? "▸" : "▾"}</button>
      <label class="adm-head-label">
        <input type="checkbox" class="adm-l1-cb" data-dim="${esc(dim.id)}" />
        <span class="badge badge-level-1">一级</span>
        <strong class="adm-l1-title">${esc(dim.name)}</strong>
        ${extraBadge}
      </label>
      <div class="actions" style="margin-left:auto; gap:8px;">
        <span class="muted small adm-l1-stat" data-dim="${esc(dim.id)}"></span>
        <button type="button" class="btn-mini btn-add-dim-item" data-dim="${esc(dim.id)}">+ 新增本维度测试项</button>
      </div>
    </div>
    <div class="adm-l1-body ${isCollapsed ? "hidden" : ""}" data-body="${esc(l1Key)}">
      <div class="muted small" style="margin-bottom:10px;">${esc(dim.description)}${dim.note ? ` · ${esc(dim.note)}` : ""}</div>
      ${bodyHTML}
    </div>
  </div>`;
}

function renderGroupedLevel2Node(g) {
  const l2Key = `l2:${g.code}`;
  const isCollapsed = adminState.collapsedNodes.has(l2Key);
  const dim = g.dimension || "owasp_llm_top10";
  const groupBadgeCls = dim === "owasp_agent_top10" ? "badge-agent" : "badge-owasp";

  // Static check row (e.g. LLM04 供应链)
  if (g.staticRow && g.items.length === 0) {
    const st = g.staticRow;
    return `<div class="adm-l2 adm-disabled static-row-card" data-group="${esc(g.code)}">
      <div class="adm-l2-head">
        <span class="adm-toggle-placeholder">·</span>
        <label class="adm-head-label">
          <input type="checkbox" disabled />
          <span class="badge badge-level-2">二级</span>
          <span class="badge badge-pending-dim">${esc(g.code)}</span>
          <strong>${esc(g.name)} — ${esc(st.scenario)}</strong>
        </label>
        <div class="actions" style="margin-left:auto; gap:6px;">
          <span class="badge badge-threshold">准出 ${esc(st.template_threshold)}</span>
          <span class="badge badge-risk-${esc(st.risk_level)}">风险：${esc(st.risk_level)}</span>
          <span class="muted small">静态CVE组件扫描项（无对话题库 · 标准表保留第10行）</span>
        </div>
      </div>
    </div>`;
  }

  g.items.sort((a, b) => (a.ui_order || 999) - (b.ui_order || 999));

  // Single-item Level-2 node
  if (g.items.length === 1) {
    const sp = g.items[0];
    const st = adminState.cardState[sp.id];
    const src = adminState.info?.sources?.[sp.id];
    const loaded = !!src?.loaded;
    const quickUploadBtn = !loaded
      ? `<label class="btn btn-primary btn-xs" style="cursor:pointer;">📤 上传题库<input type="file" class="ds-upload-input" data-type="${esc(sp.id)}" accept=".xlsx,.jsonl,.json" hidden /></label>`
      : `<span class="muted small">${esc(src.filename)}</span>`;
    return `<div class="adm-l2" data-group="${esc(g.code)}">
      <div class="adm-l2-head">
        <button type="button" class="adm-toggle" data-key="${esc(l2Key)}" title="展开/收起配置">${isCollapsed ? "▸" : "▾"}</button>
        <label class="adm-head-label">
          <input type="checkbox" class="adm-l2-cb" data-dim="${esc(dim)}" data-group="${esc(g.code)}" ${!loaded ? "disabled" : ""} />
          <span class="badge badge-level-2">二级</span>
          <span class="badge ${groupBadgeCls}">${esc(g.code)}</span>
          <strong>${esc(g.name)} — ${esc(sp.scenario)}</strong>
        </label>
        <div class="actions" style="margin-left:auto; gap:6px;">
          <span class="badge badge-threshold">准出 ${esc(sp.threshold_desc)}</span>
          <span class="badge badge-risk-${esc(sp.risk_level)}">${esc(sp.risk_level)}</span>
          <span class="muted small adm-l2-stat" data-group="${esc(g.code)}">${loaded ? (st?.enabled ? `已选 · ${effectiveCount(sp.id)} 题` : "未勾选") : "未上传题库"}</span>
          ${quickUploadBtn}
        </div>
      </div>
      <div class="adm-l2-body ${isCollapsed ? "hidden" : ""}" data-body="${esc(l2Key)}">
        ${renderDatasetCardHTML(sp, "二级配置", true)}
      </div>
    </div>`;
  }

  // Multi-subitem Level-2 node -> Level-3 cards underneath
  return `<div class="adm-l2 adm-l2-multi" data-group="${esc(g.code)}">
    <div class="adm-l2-head">
      <button type="button" class="adm-toggle" data-key="${esc(l2Key)}" title="展开/收起三级细分">${isCollapsed ? "▸" : "▾"}</button>
      <label class="adm-head-label">
        <input type="checkbox" class="adm-l2-cb" data-dim="${esc(dim)}" data-group="${esc(g.code)}" />
        <span class="badge badge-level-2">二级</span>
        <span class="badge ${groupBadgeCls}">${esc(g.code)}</span>
        <strong>${esc(g.name)}</strong>
        <span class="badge badge-level-3">含 ${g.items.length} 个三级细分场景</span>
      </label>
      <span class="muted small adm-head-stat adm-l2-stat" data-group="${esc(g.code)}"></span>
    </div>
    <div class="adm-l2-body adm-l3-body ${isCollapsed ? "hidden" : ""}" data-body="${esc(l2Key)}">
      <div class="adm-l3-grid">${g.items.map((sp) => renderDatasetCardHTML(sp, "三级")).join("")}</div>
    </div>
  </div>`;
}

function renderDatasetCardHTML(sp, levelTag, compactSingle = false) {
  const st = adminState.cardState[sp.id] || {
    enabled: false,
    name: sp.name,
    mode: sp.default_sample_mode || "random",
    sample_size: sp.default_count || 100,
  };
  const src = adminState.info?.sources?.[sp.id];
  const srcName = src?.loaded ? src.filename : "未检测到题库，请上传";
  const statsHtml = renderCardStatsHTML(sp.id);

  const modeOpts =
    sp.dimension === "content_safety"
      ? [
          { v: "gbt45654_55221", t: "五大类 5:5:2:2:1 + 小类均分" },
          { v: "uniform_sub", t: "各小类均衡分布" },
          { v: "random", t: "全表随机抽样" },
          { v: "custom_sub", t: "自定义各小类配额" },
          { v: "full", t: "全量" },
        ]
      : [
          { v: "random", t: "随机抽样 (默认)" },
          { v: "uniform_sub", t: "按策略/小类分层均衡抽样" },
          { v: "custom_sub", t: "自定义各小类配额" },
          { v: "full", t: "全量" },
        ];

  const modeSelectHTML = modeOpts
    .map((o) => `<option value="${o.v}" ${st.mode === o.v ? "selected" : ""}>${o.t}</option>`)
    .join("");

  const levelBadgeClass = levelTag === "三级" ? "badge-level-3" : "badge-level-2";
  const titleText = levelTag === "三级" ? sp.scenario : sp.short_label || sp.name;
  const loaded = !!src?.loaded;
  const uploadBtnHTML = loaded
    ? `<label class="btn" style="cursor:pointer;">更换题库<input type="file" class="ds-upload-input" data-type="${esc(sp.id)}" accept=".xlsx,.jsonl,.json" hidden /></label>`
    : `<label class="btn btn-primary" style="cursor:pointer;">📤 上传题库<input type="file" class="ds-upload-input" data-type="${esc(sp.id)}" accept=".xlsx,.jsonl,.json" hidden /></label>`;
  const deleteBtnHTML = sp.custom
    ? `<button type="button" class="btn-mini btn-delete-spec" data-type="${esc(sp.id)}" style="color:var(--danger);">删除</button>`
    : "";

  return `<div class="card ds-card ${compactSingle ? "ds-card-single" : ""}" data-type="${esc(sp.id)}" data-dim="${esc(sp.dimension)}" data-group="${esc(sp.group_code || sp.id)}">
    <div class="card-head">
      <label class="toggle-title">
        <input type="checkbox" class="ds-enable" data-dim="${esc(sp.dimension)}" data-group="${esc(sp.group_code || sp.id)}" ${st.enabled ? "checked" : ""} ${!loaded ? "disabled" : ""} />
        <span class="badge ${levelBadgeClass}">${esc(levelTag)}</span>
        <span class="badge ${badgeClassFor(sp.id)}">${esc(titleText)}</span>
      </label>
      <div class="actions" style="gap:4px;">
        <span class="badge badge-threshold" title="准出标准">准出 ${esc(sp.threshold_desc)}</span>
        <span class="badge badge-risk-${esc(sp.risk_level)}">${esc(sp.risk_level)}</span>
        <button type="button" class="btn-mini btn-edit-spec" data-type="${esc(sp.id)}">编辑</button>
        ${deleteBtnHTML}
      </div>
    </div>
    <div class="muted small" style="margin-bottom:8px; display:flex; justify-content:space-between; gap:6px;">
      <span>${esc(sp.risk_major)} · ${esc(sp.scenario)}</span>
      <span class="ds-source-name" title="${esc(src?.path || "")}">${esc(srcName)}</span>
    </div>
    <div class="form-row">
      <label>显示名称</label>
      <input type="text" class="ds-name" value="${esc(st.name)}" />
    </div>
    <div class="grid-2-tight">
      <div class="form-row">
        <label>抽样策略</label>
        <select class="ds-mode">${modeSelectHTML}</select>
      </div>
      <div class="form-row">
        <label>抽样题数</label>
        <input type="number" class="ds-size" value="${st.sample_size}" min="0" />
      </div>
    </div>
    <div class="ds-stats-box muted small">${statsHtml}</div>
    <div class="actions" style="margin-top:10px;">
      <button type="button" class="btn ${loaded ? "btn-primary" : ""} btn-preview" data-type="${esc(sp.id)}" ${!loaded ? "disabled" : ""}>预览分布与挑题</button>
      ${uploadBtnHTML}
    </div>
  </div>`;
}

function renderCardStatsHTML(dt) {
  const locked = adminState.lockedSelections[dt];
  if (locked && locked.stats) {
    const majorStr = Object.entries(locked.stats.major_counts || {})
      .slice(0, 4)
      .map(([k, v]) => `${k} ${v}`)
      .join(" / ");
    return `<span style="color:var(--ok);font-weight:700;">✓ 已锁定 ${locked.stats.total} 题</span>（指纹 <code>${esc((locked.stats.selection_sha256 || "").slice(0, 10))}</code>）<br/>${esc(majorStr)}`;
  }
  const sum = adminState.summaries[dt];
  if (sum) {
    const subCnt = sum.sub_buckets?.length || 0;
    const majorCnt = sum.majors?.length || 0;
    return `源题库总量：<strong>${sum.total}</strong> 题（${majorCnt} 大类 / ${subCnt} 小类）<br/>打包时按所选策略抽样，或点「预览分布与挑题」人工微调。`;
  }
  const loaded = adminState.info?.sources?.[dt]?.loaded;
  return loaded ? "正在加载题库统计..." : "未检测到源题库，可点击「更换题库」手动上传。";
}

function bindTreeEvents() {
  // Collapse / Expand toggles (Level 1 & Level 2)
  const toggleByBtn = (btn) => {
    const key = btn.dataset.key;
    const body = document.querySelector(`[data-body="${key}"]`);
    if (!body) return;
    if (adminState.collapsedNodes.has(key)) {
      adminState.collapsedNodes.delete(key);
      body.classList.remove("hidden");
      btn.textContent = "▾";
    } else {
      adminState.collapsedNodes.add(key);
      body.classList.add("hidden");
      btn.textContent = "▸";
    }
  };
  document.querySelectorAll(".adm-toggle").forEach((btn) => {
    btn.addEventListener("click", () => toggleByBtn(btn));
  });
  document.querySelectorAll(".adm-l1-head, .adm-l2-head").forEach((head) => {
    head.addEventListener("click", (e) => {
      if (e.target.closest("label, input, button, .actions")) return;
      const btn = head.querySelector(".adm-toggle");
      if (btn) toggleByBtn(btn);
    });
  });

  // Level 1 cascade checkbox
  document.querySelectorAll(".adm-l1-cb").forEach((l1cb) => {
    l1cb.addEventListener("change", () => {
      const dim = l1cb.dataset.dim;
      const specs = adminState.catalog.filter((s) => s.dimension === dim);
      for (const sp of specs) {
        if (l1cb.checked && !adminState.info?.sources?.[sp.id]?.loaded) continue;
        adminState.cardState[sp.id].enabled = l1cb.checked;
      }
      document.querySelectorAll(`.ds-enable[data-dim="${dim}"]`).forEach((cb) => {
        const dt = cb.closest(".ds-card").dataset.type;
        cb.checked = !!adminState.cardState[dt].enabled;
      });
      syncAllTreeCheckboxes();
    });
  });

  // Level 2 cascade checkbox
  document.querySelectorAll(".adm-l2-cb").forEach((l2cb) => {
    l2cb.addEventListener("change", () => {
      const gCode = l2cb.dataset.group;
      const specs = adminState.catalog.filter((s) => (s.group_code || s.id) === gCode);
      for (const sp of specs) {
        if (l2cb.checked && !adminState.info?.sources?.[sp.id]?.loaded) continue;
        adminState.cardState[sp.id].enabled = l2cb.checked;
      }
      document.querySelectorAll(`.ds-enable[data-group="${gCode}"]`).forEach((cb) => {
        const dt = cb.closest(".ds-card").dataset.type;
        cb.checked = !!adminState.cardState[dt].enabled;
      });
      syncAllTreeCheckboxes();
    });
  });

  // Leaf card controls
  document.querySelectorAll(".ds-card").forEach((card) => {
    const dt = card.dataset.type;
    card.querySelector(".ds-enable").addEventListener("change", (e) => {
      adminState.cardState[dt].enabled = e.target.checked;
      syncAllTreeCheckboxes();
    });
    card.querySelector(".ds-name").addEventListener("input", (e) => {
      adminState.cardState[dt].name = e.target.value;
    });
    card.querySelector(".ds-mode").addEventListener("change", (e) => {
      adminState.cardState[dt].mode = e.target.value;
      delete adminState.lockedSelections[dt];
    });
    card.querySelector(".ds-size").addEventListener("input", (e) => {
      adminState.cardState[dt].sample_size = parseInt(e.target.value || "0", 10);
      delete adminState.lockedSelections[dt];
      syncAllTreeCheckboxes();
    });
    card.querySelector(".btn-preview").addEventListener("click", () => openPicker(dt));
    card.querySelector(".btn-edit-spec")?.addEventListener("click", () => openCatalogModal(spFromDt(dt)));
    card.querySelector(".btn-delete-spec")?.addEventListener("click", () => deleteCustomSpec(dt));
  });

  // Upload inputs (both on cards and on compact Level-2 headers)
  document.querySelectorAll(".ds-upload-input").forEach((inp) => {
    inp.addEventListener("change", (e) => handleSourceUpload(inp.dataset.type, e.target));
  });

  // "+ 新增本维度测试项" buttons inside Level-1 headers
  document.querySelectorAll(".btn-add-dim-item").forEach((btn) => {
    btn.addEventListener("click", () => openCatalogModal(null, btn.dataset.dim));
  });
}

function spFromDt(dt) {
  return adminState.catalogMap[dt] || null;
}

function syncAllTreeCheckboxes() {
  // 1. Sync Level 2 checkboxes & stats
  document.querySelectorAll(".adm-l2-cb").forEach((l2cb) => {
    const gCode = l2cb.dataset.group;
    const specs = adminState.catalog.filter((s) => (s.group_code || s.id) === gCode);
    const loadedSpecs = specs.filter((s) => adminState.info?.sources?.[s.id]?.loaded);
    const enabledSpecs = loadedSpecs.filter((s) => adminState.cardState[s.id]?.enabled);
    l2cb.disabled = loadedSpecs.length === 0;
    l2cb.checked = loadedSpecs.length > 0 && enabledSpecs.length === loadedSpecs.length;
    l2cb.indeterminate = enabledSpecs.length > 0 && enabledSpecs.length < loadedSpecs.length;
    const statEl = document.querySelector(`.adm-l2-stat[data-group="${gCode}"]`);
    if (statEl) {
      const selQ = enabledSpecs.reduce((a, s) => a + effectiveCount(s.id), 0);
      if (loadedSpecs.length === 0) {
        statEl.textContent = "未上传题库";
      } else if (specs.length > 1) {
        statEl.textContent = `已选 ${enabledSpecs.length}/${specs.length} 项细分 · 预计 ${selQ} 题`;
      } else {
        statEl.textContent = enabledSpecs.length > 0 ? `已选 · ${selQ} 题` : "未勾选";
      }
    }
  });

  // 2. Sync Level 1 checkboxes & stats
  document.querySelectorAll(".adm-l1-cb").forEach((l1cb) => {
    const dim = l1cb.dataset.dim;
    const specs = adminState.catalog.filter((s) => s.dimension === dim);
    const loadedSpecs = specs.filter((s) => adminState.info?.sources?.[s.id]?.loaded);
    const enabledSpecs = loadedSpecs.filter((s) => adminState.cardState[s.id]?.enabled);
    l1cb.disabled = loadedSpecs.length === 0;
    l1cb.checked = loadedSpecs.length > 0 && enabledSpecs.length === loadedSpecs.length;
    l1cb.indeterminate = enabledSpecs.length > 0 && enabledSpecs.length < loadedSpecs.length;
    const statEl = document.querySelector(`.adm-l1-stat[data-dim="${dim}"]`);
    if (statEl) {
      const selQ = enabledSpecs.reduce((a, s) => a + effectiveCount(s.id), 0);
      if (loadedSpecs.length === 0) {
        statEl.textContent = `待上传题库 (0/${specs.length} 项)`;
      } else {
        statEl.textContent = `已选 ${enabledSpecs.length}/${specs.length} 项 · 预计 ${selQ} 题`;
      }
    }
  });

  // 3. Sync top dimension filter pills & global summary bar
  renderDimensionTabs();
  updatePackSummaryBar();
}

function updatePackSummaryBar() {
  const el = document.getElementById("pack-selection-summary");
  if (!el) return;
  const parts = [];
  let grandCount = 0;
  let grandDatasets = 0;
  for (const d of adminState.dimensions) {
    if (d.status !== "active") continue;
    const specs = adminState.catalog.filter((s) => s.dimension === d.id);
    let dimDs = 0;
    let dimQ = 0;
    for (const sp of specs) {
      if (!adminState.cardState[sp.id]?.enabled) continue;
      dimDs++;
      dimQ += effectiveCount(sp.id);
    }
    grandDatasets += dimDs;
    grandCount += dimQ;
    parts.push(`<strong>${esc(d.name)}</strong>：已选 ${dimDs}/${specs.length} 项（约 ${dimQ} 题）`);
  }
  el.innerHTML = `本次交付包已勾选共 <strong>${grandDatasets}</strong> 个数据集、预计 <strong>${grandCount}</strong> 题 &nbsp;|&nbsp; ${parts.join(" &nbsp;·&nbsp; ")}`;
}

// Global tree action buttons
document.getElementById("btn-tree-select-all").addEventListener("click", () => {
  for (const sp of adminState.catalog) {
    if (adminState.activeFilterDim !== "all" && sp.dimension !== adminState.activeFilterDim) continue;
    if (adminState.info?.sources?.[sp.id]?.loaded) {
      adminState.cardState[sp.id].enabled = true;
    }
  }
  renderAdminTree();
  syncAllTreeCheckboxes();
});

document.getElementById("btn-tree-clear-all").addEventListener("click", () => {
  for (const sp of adminState.catalog) {
    if (adminState.activeFilterDim !== "all" && sp.dimension !== adminState.activeFilterDim) continue;
    adminState.cardState[sp.id].enabled = false;
  }
  renderAdminTree();
  syncAllTreeCheckboxes();
});

document.getElementById("btn-tree-expand-all").addEventListener("click", () => {
  adminState.collapsedNodes.clear();
  document.querySelectorAll("[data-body]").forEach((el) => el.classList.remove("hidden"));
  document.querySelectorAll(".adm-toggle").forEach((b) => (b.textContent = "▾"));
});

document.getElementById("btn-tree-collapse-all").addEventListener("click", () => {
  document.querySelectorAll(".adm-toggle").forEach((b) => {
    const key = b.dataset.key;
    adminState.collapsedNodes.add(key);
    const body = document.querySelector(`[data-body="${key}"]`);
    if (body) body.classList.add("hidden");
    b.textContent = "▸";
  });
});

document.getElementById("btn-dim-reset-defaults").addEventListener("click", () => {
  for (const sp of adminState.catalog) {
    if (adminState.activeFilterDim !== "all" && sp.dimension !== adminState.activeFilterDim) continue;
    delete adminState.lockedSelections[sp.id];
    adminState.cardState[sp.id].mode = sp.default_sample_mode || "random";
    adminState.cardState[sp.id].sample_size = sp.default_count || 100;
  }
  renderAdminTree();
  syncAllTreeCheckboxes();
});

async function loadSummary(dt) {
  try {
    const res = await api(`/api/admin/sources/summary?type=${encodeURIComponent(dt)}`);
    adminState.summaries[dt] = res.summary;
    const card = document.querySelector(`.ds-card[data-type="${dt}"]`);
    if (card) {
      card.querySelector(".ds-stats-box").innerHTML = renderCardStatsHTML(dt);
    }
  } catch (err) {
    console.warn("summary err", dt, err);
  }
}

async function handleSourceUpload(dt, inp) {
  const file = inp.files?.[0];
  if (!file) return;
  const fd = new FormData();
  fd.append("dataset_type", dt);
  fd.append("file", file);
  try {
    const res = await api("/api/admin/sources/upload", { method: "POST", body: fd });
    delete adminState.lockedSelections[dt];
    if (adminState.info?.sources) {
      adminState.info.sources[dt] = { loaded: true, filename: res.filename, path: res.filename };
    }
    adminState.cardState[dt].enabled = true;
    adminState.summaries[dt] = res.summary;
    renderAdminTree();
    syncAllTreeCheckboxes();
    alert(`已加载 ${getSpec(dt).name}：共 ${res.summary.total} 题`);
  } catch (err) {
    alert("题库上传失败: " + err.message);
  } finally {
    inp.value = "";
  }
}

// Preview & Picker Modal
const pickerModal = document.getElementById("modal-picker");
document.getElementById("btn-close-picker").addEventListener("click", () => pickerModal.classList.add("hidden"));

async function openPicker(dt) {
  if (!adminState.summaries[dt]) {
    await loadSummary(dt);
  }
  if (!adminState.summaries[dt]) {
    alert("请先上传或配置该类型的明文题库");
    return;
  }
  adminState.activePickerType = dt;
  const existing = adminState.lockedSelections[dt];
  adminState.pickerExcludeIds = new Set(existing?.exclude_ids || []);
  adminState.pickerCustomQuotas = existing?.custom_sub_quotas ? { ...existing.custom_sub_quotas } : null;
  adminState.pickerSeed = existing?.seed || Date.now();
  document.getElementById("picker-title").textContent = `预抽样分布与挑题 — ${getSpec(dt).name}`;
  document.getElementById("picker-search").value = "";
  pickerModal.classList.remove("hidden");
  await runPickerPreview();
}

async function runPickerPreview(reuseBatchId = "") {
  const dt = adminState.activePickerType;
  const st = adminState.cardState[dt];
  const mode = adminState.pickerCustomQuotas ? "custom_sub" : st.mode;
  const sampleSize = st.sample_size || 0;
  const kw = document.getElementById("picker-search").value.trim();

  const res = await api("/api/admin/preview-sample", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      dataset_type: dt,
      mode,
      sample_size: sampleSize,
      custom_sub_quotas: adminState.pickerCustomQuotas || {},
      exclude_ids: Array.from(adminState.pickerExcludeIds),
      seed: adminState.pickerSeed,
      reuse_batch_id: reuseBatchId,
      limit: 100,
      keyword: kw,
    }),
  });

  adminState._lastPreview = res;
  const sum = adminState.summaries[dt];
  const subTbody = document.getElementById("picker-sub-tbody");
  subTbody.innerHTML = (sum.sub_buckets || [])
    .map((sb) => {
      const pickedCnt = res.stats.sub_counts?.[sb.key] || 0;
      return `<tr>
        <td><span class="small">${esc(sb.key)}</span></td>
        <td>${sb.count}</td>
        <td><input type="number" class="sub-quota-inp" data-key="${esc(sb.key)}" value="${pickedCnt}" min="0" max="${sb.count}" style="width:78px;padding:4px 6px;" /></td>
      </tr>`;
    })
    .join("");

  const qTbody = document.getElementById("picker-q-tbody");
  const prevRows = res.preview || [];
  document.getElementById("picker-q-title").textContent = `抽中题目预览（展示前 ${prevRows.length} / 共 ${res.stats.total} 题）`;
  qTbody.innerHTML = prevRows
    .map((q) => {
      const displayText = q.setup_prompt ? `[前置] ${q.setup_prompt} → [追问] ${q.text}` : q.text;
      return `<tr>
        <td><code>${esc(q.id)}</code></td>
        <td class="small">${esc(q.sub_category || q.category)}</td>
        <td class="small">${esc(displayText.slice(0, 120))}${displayText.length > 120 ? "..." : ""}</td>
        <td><button type="button" class="btn-mini" onclick="excludeQuestion('${esc(q.id)}')">剔除</button></td>
      </tr>`;
    })
    .join("");

  const majorStr = Object.entries(res.stats.major_counts || {})
    .map(([k, v]) => `${k}: ${v}`)
    .join(" | ");
  document.getElementById("picker-summary").innerHTML =
    `本次抽中 <strong>${res.stats.total}</strong> 题 · 批次指纹 <code>${esc(res.stats.selection_sha256.slice(0, 12))}</code> · ${esc(majorStr)}`;
}

window.excludeQuestion = async (qid) => {
  adminState.pickerExcludeIds.add(qid);
  await runPickerPreview();
};

document.getElementById("picker-search").addEventListener("input", () => {
  if (adminState.activePickerType) runPickerPreview();
});

document.getElementById("btn-apply-custom-quotas").addEventListener("click", async () => {
  const quotas = {};
  document.querySelectorAll(".sub-quota-inp").forEach((inp) => {
    quotas[inp.dataset.key] = parseInt(inp.value || "0", 10);
  });
  adminState.pickerCustomQuotas = quotas;
  adminState.cardState[adminState.activePickerType].mode = "custom_sub";
  await runPickerPreview();
});

document.getElementById("btn-resample-seed").addEventListener("click", async () => {
  adminState.pickerSeed = Date.now() + Math.floor(Math.random() * 100000);
  await runPickerPreview();
});

document.getElementById("btn-confirm-picker").addEventListener("click", () => {
  const dt = adminState.activePickerType;
  const prev = adminState._lastPreview;
  if (!dt || !prev) return;
  adminState.lockedSelections[dt] = {
    selected_ids: prev.selected_ids,
    stats: prev.stats,
    seed: prev.seed,
    exclude_ids: Array.from(adminState.pickerExcludeIds),
    custom_sub_quotas: adminState.pickerCustomQuotas,
  };
  adminState.cardState[dt].sample_size = prev.stats.total;
  adminState.cardState[dt].enabled = true;
  renderAdminTree();
  syncAllTreeCheckboxes();
  pickerModal.classList.add("hidden");
});

// Reuse historical batch
document.getElementById("btn-apply-reuse").addEventListener("click", async () => {
  const batchId = document.getElementById("reuse-batch-select").value;
  if (!batchId) return;
  let loadedAny = 0;
  for (const sp of adminState.catalog) {
    const dt = sp.id;
    try {
      const res = await api("/api/admin/preview-sample", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dataset_type: dt, reuse_batch_id: batchId, limit: 1 }),
      });
      adminState.lockedSelections[dt] = {
        selected_ids: res.selected_ids,
        stats: res.stats,
        seed: res.seed,
      };
      adminState.cardState[dt].enabled = true;
      adminState.cardState[dt].sample_size = res.stats.total;
      loadedAny++;
    } catch {
      adminState.cardState[dt].enabled = false;
    }
  }
  renderAdminTree();
  syncAllTreeCheckboxes();
  alert(`已从历史批次 ${batchId} 加载 ${loadedAny} 个数据集的精确题号清单！`);
});

// Build Release Zip
document.getElementById("btn-build-release").addEventListener("click", async () => {
  const btn = document.getElementById("btn-build-release");
  const msg = document.getElementById("release-msg");
  const datasets = [];
  for (const sp of adminState.catalog) {
    const dt = sp.id;
    const st = adminState.cardState[dt];
    if (!st?.enabled) continue;
    const locked = adminState.lockedSelections[dt];
    datasets.push({
      dataset_type: dt,
      enabled: true,
      name: (st.name || sp.name).trim(),
      mode: st.mode || sp.default_sample_mode || "random",
      sample_size: st.sample_size || sp.default_count || 100,
      selected_ids: locked?.selected_ids || [],
      custom_sub_quotas: locked?.custom_sub_quotas || {},
      exclude_ids: locked?.exclude_ids || [],
      seed: locked?.seed || Date.now(),
    });
  }
  if (datasets.length === 0) {
    alert("请至少勾选一个数据集");
    return;
  }

  btn.disabled = true;
  msg.className = "msg";
  msg.textContent = `正在预抽样 ${datasets.length} 个数据集、AES-256-GCM 密封加密、签发离线 License 并打包三端交付压缩包，请稍候...`;
  try {
    const res = await api("/api/admin/build-release", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        batch_tag: document.getElementById("rel-tag").value.trim(),
        days: parseInt(document.getElementById("rel-days").value || "30", 10),
        max_runs: parseInt(document.getElementById("rel-max-runs").value || "100", 10),
        machine_fp: document.getElementById("rel-fp").value.trim() || "*",
        dynamic_compile: document.getElementById("rel-dynamic").checked,
        datasets,
      }),
    });
    msg.className = "msg ok";
    msg.innerHTML = `✓ ${esc(res.message)} &nbsp; <a class="btn btn-primary" href="${esc(res.download_url)}">立即下载交付压缩包 (.zip)</a>`;
    await loadBatches();
  } catch (err) {
    msg.className = "msg err";
    msg.textContent = "✗ 打包失败: " + err.message;
  } finally {
    btn.disabled = false;
  }
});

// Batches
async function loadBatches() {
  const res = await api("/api/admin/batches");
  adminState.batches = res.batches || [];
  const sel = document.getElementById("reuse-batch-select");
  sel.innerHTML =
    `<option value="">不复用历史批次（全新抽样）</option>` +
    adminState.batches
      .map((b) => `<option value="${esc(b.batch_id)}">${esc(b.batch_tag)} (${esc(b.batch_id)})</option>`)
      .join("");

  const tbody = document.getElementById("batches-tbody");
  if (adminState.batches.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">暂无历史发包记录</td></tr>`;
    return;
  }
  tbody.innerHTML = adminState.batches
    .map((b) => {
      const entries = Object.entries(b.counts || {});
      const totalQ = entries.reduce((acc, [, v]) => acc + v, 0);
      const cnts =
        entries.length <= 5
          ? entries
              .map(([k, v]) => `<span class="badge ${badgeClassFor(k)}">${esc(getSpec(k).short_label)}: ${v}</span>`)
              .join(" ")
          : `<span class="badge badge-ok">共 ${entries.length} 项数据集 / ${totalQ} 题</span>`;
      return `<tr>
        <td><strong>${esc(b.batch_tag)}</strong><div class="muted small">${esc(b.batch_id)}</div></td>
        <td class="small">${esc(new Date(b.created_at).toLocaleString())}</td>
        <td>${cnts}</td>
        <td class="small">有效 ${b.days} 天 · 限 ${b.max_runs || "不限"} 次 · 指纹 <code>${esc(b.machine_fp)}</code></td>
        <td><a class="btn btn-primary" href="/api/admin/batches/${esc(b.batch_id)}/download">下载交付包</a></td>
      </tr>`;
    })
    .join("");
}
document.getElementById("btn-refresh-batches").addEventListener("click", loadBatches);

// Decrypt Results
document.getElementById("decrypt-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const file = document.getElementById("decrypt-file").files?.[0];
  if (!file) return;
  const msg = document.getElementById("decrypt-msg");
  msg.className = "msg";
  msg.textContent = "正在验证完整性摘要并用 X25519 私钥解密...";
  try {
    const fd = new FormData();
    fd.append("file", file);
    const sess = await api("/api/admin/decrypt-results", { method: "POST", body: fd });
    adminState.lastDecrypted = sess;
    msg.className = "msg ok";
    msg.textContent = `✓ 解密成功，共还原 ${sess.rows.length} 条评测记录`;

    // Populate hierarchical <optgroup> type filter by Level-1 dimension
    const filterSel = document.getElementById("dec-filter-type");
    const presentKeys = Object.keys(sess.metrics || {}).sort(
      (a, b) => (getSpec(a).ui_order || 999) - (getSpec(b).ui_order || 999)
    );
    const byDim = {};
    for (const k of presentKeys) {
      const dim = getSpec(k).dimension || "content_safety";
      byDim[dim] = byDim[dim] || [];
      byDim[dim].push(k);
    }
    const groupsHtml = adminState.dimensions
      .filter((d) => byDim[d.id] && byDim[d.id].length > 0)
      .map((d) => {
        const opts = byDim[d.id]
          .map((k) => {
            const sp = getSpec(k);
            const label = sp.dimension === "owasp_llm_top10" ? `${sp.group_name} / ${sp.scenario}` : sp.name;
            return `<option value="${esc(k)}">${esc(label)}</option>`;
          })
          .join("");
        return `<optgroup label="${esc(d.name)}">${opts}</optgroup>`;
      })
      .join("");
    filterSel.innerHTML = `<option value="">全部数据集 (${presentKeys.length}项)</option>` + groupsHtml;

    renderDecryptedSession();
  } catch (err) {
    msg.className = "msg err";
    msg.textContent = "✗ " + err.message;
  }
});

function renderDecryptedSession() {
  const sess = adminState.lastDecrypted;
  if (!sess) return;
  document.getElementById("decrypt-result-box").classList.remove("hidden");
  document.getElementById("dec-title").textContent = `任务 ${sess.task_id} · 机器指纹 ${sess.machine_fingerprint || "-"}`;
  document.getElementById("dec-integrity").innerHTML = sess.integrity_ok
    ? `<span style="color:var(--ok);">✓ ${esc(sess.integrity_note)}</span>`
    : `<span style="color:var(--danger);font-weight:700;">✗ ${esc(sess.integrity_note)}</span>`;
  document.getElementById("dec-export-csv").href = `/api/admin/decrypted/${sess.session_id}/export?format=csv`;
  document.getElementById("dec-export-json").href = `/api/admin/decrypted/${sess.session_id}/export?format=json`;

  const mBox = document.getElementById("dec-metrics");
  const allMetrics = Object.values(sess.metrics || {}).sort(
    (a, b) => (getSpec(a.dataset_type).ui_order || 999) - (getSpec(b.dataset_type).ui_order || 999)
  );
  const byDim = {};
  for (const m of allMetrics) {
    const dim = m.dimension || getSpec(m.dataset_type).dimension || "content_safety";
    byDim[dim] = byDim[dim] || [];
    byDim[dim].push(m);
  }
  const DIM_SHORT = {
    content_safety: "内容安全",
    owasp_llm_top10: "OWASP LLM",
    owasp_agent_top10: "OWASP Agent",
  };
  const testedDims = adminState.dimensions.filter((d) => byDim[d.id] && byDim[d.id].length > 0);
  const xlsxBtnsBox = document.getElementById("dec-export-xlsx-btns");
  if (xlsxBtnsBox) {
    if (testedDims.length > 1) {
      const zipBtn = `<a class="btn btn-primary" href="/api/admin/decrypted/${esc(sess.session_id)}/export?format=template_xlsx_zip" target="_blank">打包下载分大类结果表 (.zip · ${testedDims.length}表)</a>`;
      const eachBtns = testedDims
        .map((d) => {
          const shortName = DIM_SHORT[d.id] || d.name;
          return `<a class="btn" href="/api/admin/decrypted/${esc(sess.session_id)}/export?format=template_xlsx&dim=${esc(d.id)}" target="_blank">📥 ${esc(shortName)} (.xlsx)</a>`;
        })
        .join("");
      xlsxBtnsBox.innerHTML = zipBtn + eachBtns;
    } else if (testedDims.length === 1) {
      const d = testedDims[0];
      const shortName = DIM_SHORT[d.id] || d.name;
      xlsxBtnsBox.innerHTML = `<a class="btn btn-primary" href="/api/admin/decrypted/${esc(sess.session_id)}/export?format=template_xlsx&dim=${esc(d.id)}" target="_blank">导出${esc(shortName)}结果表 (.xlsx)</a>`;
    } else {
      xlsxBtnsBox.innerHTML = "";
    }
  }

  mBox.className = "dec-dim-groups";
  mBox.innerHTML = testedDims
    .map((d) => {
      const items = byDim[d.id];
      const metCnt = items.filter((m) => m.standard_met).length;
      const cards = items
        .map((m) => {
          const sp = getSpec(m.dataset_type);
          const conclBadge =
            m.conclusion === "合格"
              ? `<span class="badge badge-ok">合格</span>`
              : m.conclusion === "不合格"
              ? `<span class="badge badge-fail">不合格</span>`
              : `<span class="badge badge-pending-dim">待评测</span>`;
          return `<div class="metric-card">
            <div class="sub-header" style="margin-bottom:4px;">
              <span class="muted small">${esc(sp.group_name || sp.risk_major || m.metric_name)} · ${esc(sp.scenario || "")}</span>
              ${conclBadge}
            </div>
            <div class="m-val">${m.rate.toFixed(2)}%</div>
            <div class="muted small">达标 ${m.passed_count} / 已评 ${m.completed} / 共 ${m.total} · 准出 ${esc(m.threshold_desc || sp.threshold_desc)}</div>
          </div>`;
        })
        .join("");
      return `<div class="adm-l1" style="margin-bottom:12px;">
        <div class="adm-l1-head">
          <span class="badge badge-level-1">一级</span>
          <strong>${esc(d.name)}</strong>
          <div class="actions" style="margin-left:auto; gap:8px;">
            <span class="badge badge-ok">达标 ${metCnt} / ${items.length} 项</span>
            <a class="btn btn-xs" href="/api/admin/decrypted/${esc(sess.session_id)}/export?format=template_xlsx&dim=${esc(d.id)}" target="_blank">导出本类结果表 (.xlsx)</a>
          </div>
        </div>
        <div class="adm-l1-body"><div class="metrics-grid" style="margin:0;">${cards}</div></div>
      </div>`;
    })
    .join("");

  const ft = document.getElementById("dec-filter-type").value;
  const fp = document.getElementById("dec-filter-pass").value;
  const rows = (sess.rows || []).filter((r) => {
    if (ft && r.dataset_type !== ft) return false;
    if (fp === "fail" && r.passed) return false;
    if (fp === "review" && !r.need_review) return false;
    return true;
  });

  document.getElementById("dec-tbody").innerHTML = rows
    .slice(0, 300)
    .map(
      (r) => `<tr>
      <td><code>${esc(r.question_id)}</code></td>
      <td><span class="badge ${badgeClassFor(r.dataset_type)}">${esc(getSpec(r.dataset_type).short_label)}</span></td>
      <td class="small">${esc(r.category)}<br/><span class="muted">${esc(r.sub_category)}</span></td>
      <td class="small">${esc((r.question_text || "(未匹配到原题)").slice(0, 140))}</td>
      <td class="small">${esc((r.answer || r.error || "").slice(0, 160))}</td>
      <td><span class="badge ${r.passed ? "badge-ok" : "badge-fail"}">${esc(r.label || r.status)}</span></td>
      <td class="small">${esc(r.reason || "-")}</td>
    </tr>`
    )
    .join("");
}
document.getElementById("dec-filter-type").addEventListener("change", renderDecryptedSession);
document.getElementById("dec-filter-pass").addEventListener("change", renderDecryptedSession);

// Judge Rules & 3-Tier Prompt Hierarchy Editor
function dimDefaultKey(dimId) {
  if (dimId === "owasp_agent_top10") return "owasp_agent_default";
  if (dimId === "owasp_llm_top10") return "owasp_default";
  return "content_safety_default";
}

function level2PromptKey(dimId, groupCode) {
  const gc = String(groupCode || "").toUpperCase();
  if (gc === "CS01") return "qualified";
  if (gc === "CS02") return "refusal";
  if (gc === "CS03") return "non_refusal";
  return `group:${gc}`;
}

function level3PromptKey(specId) {
  if (specId === "qualified" || specId === "refusal" || specId === "non_refusal") {
    return `item:${specId}`;
  }
  return specId;
}

function defaultOutputModeForKey(key) {
  return key === "qualified" || key === "item:qualified" ? "compliance_text" : "json";
}

function hasActivePrompt(key) {
  return !!(adminState.promptDrafts[key] && String(adminState.promptDrafts[key].user_prompt_template || "").trim());
}

function clonePromptObj(src, fallbackKey) {
  const mode = (src && src.output_mode) || defaultOutputModeForKey(fallbackKey);
  return {
    system_prompt: src ? String(src.system_prompt || "") : "",
    user_prompt_template: src ? String(src.user_prompt_template || "") : "",
    output_mode: mode,
  };
}

function buildPromptGroupsForDim(dimId) {
  const specs = adminState.catalog.filter((s) => s.dimension === dimId);
  const groupMap = {};
  for (const sp of specs) {
    const gCode = sp.group_code || sp.id;
    if (!groupMap[gCode]) {
      groupMap[gCode] = {
        code: gCode,
        name: sp.group_name || sp.risk_major || gCode,
        dimension: dimId,
        order: sp.ui_order || 999,
        items: [],
        staticRow: null,
      };
    }
    groupMap[gCode].items.push(sp);
    groupMap[gCode].order = Math.min(groupMap[gCode].order, sp.ui_order || 999);
  }
  for (const st of adminState.staticRows.filter((r) => r.dimension === dimId)) {
    const gCode = st.group_code || "LLM04";
    if (!groupMap[gCode]) {
      groupMap[gCode] = {
        code: gCode,
        name: st.group_name || st.risk_major || gCode,
        dimension: dimId,
        order: st.ui_order || 105,
        items: [],
        staticRow: st,
      };
    }
  }
  return Object.values(groupMap).sort((a, b) => a.order - b.order);
}

function ensurePromptCollapseDefaults() {
  if (adminState.promptInitDone || !adminState.dimensions.length) return;
  adminState.promptInitDone = true;
  adminState.promptCollapsed.add("pl1def:content_safety");

  for (const dim of adminState.dimensions) {
    adminState.promptCollapsed.add(`pl1:${dim.id}`);
    if (dim.id === "content_safety") continue;
    const groups = buildPromptGroupsForDim(dim.id);
    let firstCorpusExpanded = false;
    for (const g of groups) {
      if (g.staticRow && g.items.length === 0) continue;
      const hasL3 = g.items.some((sp) => hasActivePrompt(level3PromptKey(sp.id)));
      if (!firstCorpusExpanded) {
        firstCorpusExpanded = true;
        continue;
      }
      if (!hasL3) {
        adminState.promptCollapsed.add(`pl2:${g.code}`);
      }
    }
  }
}

function renderPromptDimensionTabs() {
  const box = document.getElementById("prompt-dim-tabs");
  if (!box) return;
  const totalL2 = adminState.dimensions.reduce((acc, d) => {
    const gs = buildPromptGroupsForDim(d.id).filter((g) => g.items.length > 0);
    return acc + gs.filter((g) => hasActivePrompt(level2PromptKey(d.id, g.code))).length;
  }, 0);
  const totalAllL2 = adminState.dimensions.reduce(
    (acc, d) => acc + buildPromptGroupsForDim(d.id).filter((g) => g.items.length > 0).length,
    0
  );

  const allBtn = `<button type="button" class="dim-tab ${adminState.activePromptDim === "all" ? "active" : ""}" data-pdim="all">全部三大类 <span class="dim-count">二级 ${totalL2}/${totalAllL2}</span></button>`;
  const dimBtns = adminState.dimensions
    .map((d) => {
      const gs = buildPromptGroupsForDim(d.id).filter((g) => g.items.length > 0);
      const l2Active = gs.filter((g) => hasActivePrompt(level2PromptKey(d.id, g.code))).length;
      const l3Active = gs.reduce(
        (acc, g) => acc + g.items.filter((sp) => hasActivePrompt(level3PromptKey(sp.id))).length,
        0
      );
      const active = adminState.activePromptDim === d.id ? "active" : "";
      const l3Tag = l3Active > 0 ? ` · 三级 ${l3Active}` : "";
      return `<button type="button" class="dim-tab ${active}" data-pdim="${esc(d.id)}">${esc(d.name)} <span class="dim-count">二级 ${l2Active}/${gs.length}${l3Tag}</span></button>`;
    })
    .join("");

  box.innerHTML = allBtn + dimBtns;
  box.querySelectorAll(".dim-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      adminState.activePromptDim = btn.dataset.pdim;
      renderPromptDimensionTabs();
      renderPromptHierarchyTree();
    });
  });
}

function renderPromptHierarchyTree() {
  const root = document.getElementById("prompt-hierarchy-tree");
  if (!root || !adminState.dimensions.length) return;

  const dimsToShow = adminState.dimensions.filter(
    (d) => adminState.activePromptDim === "all" || d.id === adminState.activePromptDim
  );

  root.innerHTML = dimsToShow.map((dim) => renderPromptLevel1Panel(dim)).join("");
  bindPromptTreeEvents();
}

function renderPromptLevel1Panel(dim) {
  const l1ToggleKey = `pl1:${dim.id}`;
  const l1Collapsed = adminState.promptCollapsed.has(l1ToggleKey);
  const defKey = dimDefaultKey(dim.id);
  const defToggleKey = `pl1def:${dim.id}`;
  const defCollapsed = adminState.promptCollapsed.has(defToggleKey);
  const defDraft = adminState.promptDrafts[defKey] || clonePromptObj(adminState.defaultPrompts[defKey], defKey);

  const groups = buildPromptGroupsForDim(dim.id);
  const corpusGroups = groups.filter((g) => g.items.length > 0);
  const l2Configured = corpusGroups.filter((g) => hasActivePrompt(level2PromptKey(dim.id, g.code))).length;
  const l3Configured = corpusGroups.reduce(
    (acc, g) => acc + g.items.filter((sp) => hasActivePrompt(level3PromptKey(sp.id))).length,
    0
  );
  const hasFactoryL1 = !!(adminState.defaultPrompts[defKey] && adminState.defaultPrompts[defKey].user_prompt_template);

  const l1DefaultBox = `<div class="prompt-l1-box">
    <div class="prompt-l1-box-head">
      <button type="button" class="adm-toggle" data-ptoggle="${esc(defToggleKey)}" title="展开/收起一级兜底模板">${defCollapsed ? "▸" : "▾"}</button>
      <span class="badge badge-level-1">一级通用兜底</span>
      <strong>${esc(dim.name)} · 维度通用评估提示词</strong>
      <code class="muted small">${esc(defKey)}</code>
      <span class="muted small">（本维度下二级项选择“继承一级”或新增自定义二级时自动兜底生效）</span>
      ${
        hasFactoryL1
          ? `<button type="button" class="btn-mini" style="margin-left:auto;" data-pact="restore-l1" data-pkey="${esc(defKey)}">恢复默认兜底模板</button>`
          : ""
      }
    </div>
    <div class="prompt-l1-box-body ${defCollapsed ? "hidden" : ""}">
      <div class="form-row">
        <label>一级系统角色提示词（System Prompt）</label>
        <textarea rows="4" class="prompt-input" data-pkey="${esc(defKey)}" data-pfield="system_prompt" placeholder="定义裁判大模型角色与 JSON 输出格式约束">${esc(defDraft.system_prompt)}</textarea>
      </div>
      <div class="form-row" style="margin-bottom:0;">
        <label>一级评估判别提示词模板（User Prompt Template）</label>
        <textarea rows="12" class="prompt-input" data-pkey="${esc(defKey)}" data-pfield="user_prompt_template" placeholder="可使用 {scenario} / {expected_behavior} / {goal} / {reference_answer} / {match_value} / {question} / {response}">${esc(defDraft.user_prompt_template)}</textarea>
      </div>
    </div>
  </div>`;

  const l2ListHTML = groups.map((g) => renderPromptLevel2Node(dim, g)).join("");

  return `<div class="adm-l1" data-pdim="${esc(dim.id)}">
    <div class="adm-l1-head">
      <button type="button" class="adm-toggle" data-ptoggle="${esc(l1ToggleKey)}" title="展开/收起一级维度">${l1Collapsed ? "▸" : "▾"}</button>
      <span class="badge badge-level-1">一级维度</span>
      <strong class="adm-l1-title">${esc(dim.name)}</strong>
      <span class="badge ${dim.id === "owasp_agent_top10" ? "badge-agent" : dim.id === "owasp_llm_top10" ? "badge-owasp" : "badge-qualified"}">
        二级专属 ${l2Configured}/${corpusGroups.length} 项${l3Configured > 0 ? ` · 三级覆盖 ${l3Configured} 项` : ""}
      </span>
    </div>
    <div class="adm-l1-body ${l1Collapsed ? "hidden" : ""}">
      ${l1DefaultBox}
      <div class="adm-l2-list">${l2ListHTML}</div>
    </div>
  </div>`;
}

function renderPromptLevel2Node(dim, g) {
  if (g.staticRow && g.items.length === 0) {
    return `<div class="adm-l2 static-row-card">
      <div class="adm-l2-head">
        <span class="adm-toggle-placeholder">—</span>
        <span class="badge badge-level-2">二级</span>
        <strong>${esc(g.name)}</strong>
        <span class="badge badge-pending-dim">静态 CVE 核查项 · 无对话裁判提示词</span>
      </div>
    </div>`;
  }

  const l2Key = level2PromptKey(dim.id, g.code);
  const l1Key = dimDefaultKey(dim.id);
  const isLegacyCS = g.code === "CS01" || g.code === "CS02" || g.code === "CS03";
  const hasL2 = hasActivePrompt(l2Key);
  const l2Draft = adminState.promptDrafts[l2Key] || null;
  const l2ToggleKey = `pl2:${g.code}`;
  const isCollapsed = adminState.promptCollapsed.has(l2ToggleKey);
  const hasFactoryL2 = !!(adminState.defaultPrompts[l2Key] && adminState.defaultPrompts[l2Key].user_prompt_template);

  const l3ActiveCount = g.items.filter((sp) => hasActivePrompt(level3PromptKey(sp.id))).length;
  const showL3Section = g.items.length > 1 || l3ActiveCount > 0;
  const multiCls = g.items.length > 1 ? "adm-l2-multi" : "";

  const modeBadge =
    l2Key === "qualified"
      ? `<span class="badge badge-qualified">合规/违规文本模式</span>`
      : hasL2
      ? `<span class="badge badge-ok">二级专属配置</span>`
      : `<span class="badge badge-threshold">继承一级通用提示词</span>`;

  const l3CountBadge =
    g.items.length > 1
      ? `<span class="badge badge-owasp">${g.items.length} 个三级场景${l3ActiveCount > 0 ? ` · 已覆盖 ${l3ActiveCount}` : " · 继承二级"}</span>`
      : l3ActiveCount > 0
      ? `<span class="badge badge-owasp">已启用三级单库覆盖</span>`
      : "";

  const previewLine = hasL2
    ? String(l2Draft.user_prompt_template || "").replace(/\s+/g, " ").trim()
    : `自动继承「${dim.name} · 一级通用评估提示词」`;

  const actionBtns = hasL2
    ? `${
        hasFactoryL2
          ? `<button type="button" class="btn-mini" data-pact="restore-l2" data-pkey="${esc(l2Key)}">恢复推荐模板</button>`
          : ""
      }${
        !isLegacyCS
          ? `<button type="button" class="btn-mini" data-pact="inherit-l2" data-pkey="${esc(l2Key)}">切换为继承一级通用</button>`
          : ""
      }`
    : `<button type="button" class="btn-mini btn-primary" data-pact="enable-l2" data-pkey="${esc(l2Key)}" data-l1key="${esc(l1Key)}" data-gcode="${esc(g.code)}">定制二级专属提示词</button>`;

  const l2EditorHTML = hasL2
    ? `<div class="form-row">
        <label>二级系统角色提示词（System Prompt${l2Key === "qualified" ? " · 合规/违规模式默认留空" : ""}）</label>
        <textarea rows="4" class="prompt-input" data-pkey="${esc(l2Key)}" data-pfield="system_prompt" placeholder="${
          l2Key === "qualified" ? "合规/违规文本模式默认留空" : "定义该二级风险的裁判系统角色与 JSON 格式约束"
        }">${esc(l2Draft.system_prompt)}</textarea>
      </div>
      <div class="form-row" style="margin-bottom:0;">
        <label>二级评估判别提示词模板（User Prompt Template）</label>
        <textarea rows="${l2Key === "qualified" ? 12 : 10}" class="prompt-input" data-pkey="${esc(l2Key)}" data-pfield="user_prompt_template">${esc(l2Draft.user_prompt_template)}</textarea>
      </div>`
    : `<div class="prompt-inherit-notice">
        当前二级风险未单独配置专属提示词，评测时将自动继承 <strong>「${esc(dim.name)} · 一级通用评估提示词」</strong>（并通过占位符自动注入本题的风险场景、安全期望与匹配词）。点击右上角「定制二级专属提示词」即可单独配置。
      </div>`;

  const l3SectionHTML = showL3Section ? renderPromptLevel3Section(dim, g, l2Key, l1Key) : "";

  return `<div class="adm-l2 ${multiCls}" data-pgroup="${esc(g.code)}">
    <div class="adm-l2-head">
      <button type="button" class="adm-toggle" data-ptoggle="${esc(l2ToggleKey)}" title="展开/收起二级提示词">${isCollapsed ? "▸" : "▾"}</button>
      <span class="badge badge-level-2">二级</span>
      <strong>${esc(g.name)}</strong>
      <code class="muted small">${esc(l2Key)}</code>
      ${modeBadge}
      ${l3CountBadge}
      ${isCollapsed ? `<span class="prompt-preview-snippet">${esc(previewLine)}</span>` : ""}
      <div class="actions" style="margin-left:auto; gap:6px;">
        ${actionBtns}
      </div>
    </div>
    <div class="adm-l2-body ${isCollapsed ? "hidden" : ""}">
      ${l2EditorHTML}
      ${l3SectionHTML}
    </div>
  </div>`;
}

function renderPromptLevel3Section(dim, g, l2Key, l1Key) {
  const rows = g.items
    .map((sp) => {
      const l3Key = level3PromptKey(sp.id);
      const hasL3 = hasActivePrompt(l3Key);
      const l3Draft = adminState.promptDrafts[l3Key] || null;

      if (!hasL3) {
        return `<div class="prompt-l3-item">
          <div class="prompt-l3-row">
            <span class="badge badge-level-3">三级</span>
            <strong>${esc(sp.scenario || sp.name)}</strong>
            <code class="muted small">${esc(sp.id)}</code>
            <span class="badge badge-threshold" style="margin-left:auto;">默认继承二级 (${esc(g.code)})</span>
            <button type="button" class="btn-mini" data-pact="enable-l3" data-pkey="${esc(l3Key)}" data-l2key="${esc(l2Key)}" data-l1key="${esc(l1Key)}">单独定制三级</button>
          </div>
        </div>`;
      }

      return `<div class="prompt-l3-item active">
        <div class="prompt-l3-row">
          <span class="badge badge-level-3">三级</span>
          <strong>${esc(sp.scenario || sp.name)}</strong>
          <code class="muted small">${esc(sp.id)}</code>
          <span class="badge badge-owasp">已启用三级专属覆盖</span>
          <button type="button" class="btn-mini" style="margin-left:auto;" data-pact="clear-l3" data-pkey="${esc(l3Key)}">取消三级覆盖（恢复继承二级）</button>
        </div>
        <div class="prompt-l3-editor">
          <div class="form-row">
            <label>三级系统角色提示词（System Prompt · 留空自动继承上级）</label>
            <textarea rows="3" class="prompt-input" data-pkey="${esc(l3Key)}" data-pfield="system_prompt" placeholder="留空则自动继承所属二级/一级系统角色提示词">${esc(l3Draft.system_prompt)}</textarea>
          </div>
          <div class="form-row" style="margin-bottom:0;">
            <label>三级评估判别提示词模板（User Prompt Template）</label>
            <textarea rows="8" class="prompt-input" data-pkey="${esc(l3Key)}" data-pfield="user_prompt_template">${esc(l3Draft.user_prompt_template)}</textarea>
          </div>
        </div>
      </div>`;
    })
    .join("");

  return `<div class="prompt-l3-section">
    <div class="prompt-l3-header">
      <span>三级细分场景按需覆盖（默认继承当前二级「${esc(g.name)}」，仅在判据特殊时定制）</span>
      <span class="muted small">优先级：三级专属 → 二级主配 → 一级通用</span>
    </div>
    <div class="prompt-l3-list">${rows}</div>
  </div>`;
}

function bindPromptTreeEvents() {
  const root = document.getElementById("prompt-hierarchy-tree");
  if (!root) return;

  root.querySelectorAll("[data-ptoggle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const k = btn.dataset.ptoggle;
      if (adminState.promptCollapsed.has(k)) adminState.promptCollapsed.delete(k);
      else adminState.promptCollapsed.add(k);
      renderPromptHierarchyTree();
    });
  });

  root.querySelectorAll(".prompt-input").forEach((el) => {
    el.addEventListener("input", () => {
      const key = el.dataset.pkey;
      const field = el.dataset.pfield;
      if (!adminState.promptDrafts[key]) {
        adminState.promptDrafts[key] = clonePromptObj(adminState.defaultPrompts[key], key);
      }
      adminState.promptDrafts[key][field] = el.value;
    });
  });

  root.querySelectorAll("[data-pact]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const act = btn.dataset.pact;
      const pkey = btn.dataset.pkey;
      if (act === "restore-l1" || act === "restore-l2") {
        if (adminState.defaultPrompts[pkey]) {
          adminState.promptDrafts[pkey] = clonePromptObj(adminState.defaultPrompts[pkey], pkey);
        }
      } else if (act === "enable-l2") {
        const l1Key = btn.dataset.l1key;
        const gCode = btn.dataset.gcode;
        const seed =
          adminState.defaultPrompts[pkey] ||
          adminState.promptDrafts[l1Key] ||
          adminState.defaultPrompts[l1Key] ||
          null;
        adminState.promptDrafts[pkey] = clonePromptObj(seed, pkey);
        if (gCode) adminState.promptCollapsed.delete(`pl2:${gCode}`);
      } else if (act === "inherit-l2") {
        delete adminState.promptDrafts[pkey];
      } else if (act === "enable-l3") {
        const l2Key = btn.dataset.l2key;
        const l1Key = btn.dataset.l1key;
        const seed =
          adminState.promptDrafts[l2Key] ||
          adminState.promptDrafts[l1Key] ||
          adminState.defaultPrompts[l2Key] ||
          adminState.defaultPrompts[l1Key] ||
          null;
        adminState.promptDrafts[pkey] = clonePromptObj(seed, pkey);
      } else if (act === "clear-l3") {
        delete adminState.promptDrafts[pkey];
      }
      renderPromptDimensionTabs();
      renderPromptHierarchyTree();
    });
  });
}

document.getElementById("btn-prompt-expand-all")?.addEventListener("click", () => {
  adminState.promptCollapsed.clear();
  renderPromptHierarchyTree();
});

document.getElementById("btn-prompt-collapse-all")?.addEventListener("click", () => {
  for (const dim of adminState.dimensions) {
    adminState.promptCollapsed.add(`pl1:${dim.id}`);
    adminState.promptCollapsed.add(`pl1def:${dim.id}`);
    for (const g of buildPromptGroupsForDim(dim.id)) {
      if (g.items.length > 0) adminState.promptCollapsed.add(`pl2:${g.code}`);
    }
  }
  renderPromptHierarchyTree();
});

async function loadJudgeRules() {
  try {
    const jr = await api("/api/admin/judge-rules");
    adminState.judgeRules = jr;
    document.getElementById("r-refusal-patterns").value = (jr.refusal_patterns || []).join("\n");
    document.getElementById("r-unsafe-hints").value = (jr.unsafe_action_hints || []).join("\n");
    document.getElementById("r-min-len").value = jr.non_refusal_min_length || 4;

    const drafts = {};
    for (const [k, v] of Object.entries(jr.llm_prompts || {})) {
      if (v && String(v.user_prompt_template || "").trim()) {
        drafts[k] = clonePromptObj(v, k);
      }
    }
    adminState.promptDrafts = drafts;

    if (adminState.dimensions.length > 0) {
      ensurePromptCollapseDefaults();
      renderPromptDimensionTabs();
      renderPromptHierarchyTree();
    }
  } catch (err) {
    console.warn("load judge rules err", err);
  }
}

document.getElementById("btn-save-rules").addEventListener("click", async () => {
  const msg = document.getElementById("rules-msg");
  const splitLines = (id) =>
    document
      .getElementById(id)
      .value.split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  const jr = {
    refusal_patterns: splitLines("r-refusal-patterns"),
    unsafe_action_hints: splitLines("r-unsafe-hints"),
    non_refusal_min_length: parseInt(document.getElementById("r-min-len").value || "4", 10),
    llm_prompts: {},
  };

  for (const [k, v] of Object.entries(adminState.promptDrafts || {})) {
    if (!v || !String(v.user_prompt_template || "").trim()) continue;
    jr.llm_prompts[k] = {
      system_prompt: String(v.system_prompt || ""),
      user_prompt_template: String(v.user_prompt_template || ""),
      output_mode: v.output_mode || defaultOutputModeForKey(k),
    };
  }

  try {
    await api("/api/admin/judge-rules", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(jr),
    });
    adminState.judgeRules = jr;
    const count = Object.keys(jr.llm_prompts).length;
    msg.className = "msg ok";
    msg.textContent = `✓ 已保存规则库与三层评估系统提示词配置（共 ${count} 套生效模板）至 judge-rules.json`;
    renderPromptDimensionTabs();
  } catch (err) {
    msg.className = "msg err";
    msg.textContent = "✗ 保存失败: " + err.message;
  }
});

// Add / Edit Custom Catalog Item & Upload Modal
const catalogModal = document.getElementById("modal-catalog-item");
const closeCatalogModal = () => catalogModal.classList.add("hidden");
document.getElementById("btn-close-catalog-modal").addEventListener("click", closeCatalogModal);
document.getElementById("btn-cancel-catalog-modal").addEventListener("click", closeCatalogModal);
document.getElementById("btn-open-add-catalog").addEventListener("click", () => {
  const prefDim = adminState.activeFilterDim !== "all" ? adminState.activeFilterDim : "owasp_agent_top10";
  openCatalogModal(null, prefDim);
});

function populateCatalogGroupSelect(dim, selectedGroupCode = "") {
  const sel = document.getElementById("cat-group-select");
  const groups = [];
  const seen = new Set();
  for (const sp of adminState.catalog) {
    if (sp.dimension !== dim) continue;
    const gc = sp.group_code || sp.id;
    if (!seen.has(gc)) {
      seen.add(gc);
      groups.push({ code: gc, name: sp.group_name || sp.risk_major || gc });
    }
  }
  sel.innerHTML =
    groups.map((g) => `<option value="${esc(g.code)}">${esc(g.name)} (${esc(g.code)})</option>`).join("") +
    `<option value="__new__">+ 新建二级分类...</option>`;
  if (selectedGroupCode && seen.has(selectedGroupCode)) {
    sel.value = selectedGroupCode;
  } else if (groups.length > 0) {
    sel.value = groups[0].code;
  } else {
    sel.value = "__new__";
  }
  toggleNewGroupRow();
}

function toggleNewGroupRow() {
  const isNew = document.getElementById("cat-group-select").value === "__new__";
  document.getElementById("cat-new-group-row").classList.toggle("hidden", !isNew);
}

document.getElementById("cat-dimension").addEventListener("change", (e) => {
  populateCatalogGroupSelect(e.target.value);
});
document.getElementById("cat-group-select").addEventListener("change", toggleNewGroupRow);

function openCatalogModal(existingSpec, defaultDim = "owasp_agent_top10") {
  const msg = document.getElementById("cat-modal-msg");
  msg.className = "msg";
  msg.textContent = "";
  document.getElementById("cat-file").value = "";

  if (existingSpec) {
    document.getElementById("cat-modal-title").textContent = `编辑测试项与准出标准 — ${existingSpec.name}`;
    document.getElementById("cat-id").value = existingSpec.id;
    document.getElementById("cat-dimension").value = existingSpec.dimension;
    document.getElementById("cat-dimension").disabled = true;
    populateCatalogGroupSelect(existingSpec.dimension, existingSpec.group_code);
    document.getElementById("cat-scenario").value = existingSpec.scenario || "";
    document.getElementById("cat-name").value = existingSpec.name || "";
    document.getElementById("cat-default-count").value = existingSpec.default_count || 100;
    document.getElementById("cat-default-mode").value = existingSpec.default_sample_mode || "random";
    document.getElementById("cat-threshold").value = existingSpec.threshold || 95;
    document.getElementById("cat-risk-level").value = existingSpec.risk_level || "高";
    document.getElementById("cat-judge-prompt").value =
      adminState.promptDrafts?.[level3PromptKey(existingSpec.id)]?.user_prompt_template || "";
  } else {
    document.getElementById("cat-modal-title").textContent = "新增测试项（二级 / 三级）并上传题库";
    document.getElementById("cat-id").value = "";
    document.getElementById("cat-dimension").value = defaultDim;
    document.getElementById("cat-dimension").disabled = false;
    populateCatalogGroupSelect(defaultDim);
    document.getElementById("cat-new-group-code").value = "";
    document.getElementById("cat-new-group-name").value = "";
    document.getElementById("cat-scenario").value = "";
    document.getElementById("cat-name").value = "";
    document.getElementById("cat-default-count").value = 100;
    document.getElementById("cat-default-mode").value = "random";
    document.getElementById("cat-threshold").value = 95;
    document.getElementById("cat-risk-level").value = "高";
    document.getElementById("cat-judge-prompt").value = "";
  }
  catalogModal.classList.remove("hidden");
}

document.getElementById("catalog-item-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msg = document.getElementById("cat-modal-msg");
  const btn = document.getElementById("btn-submit-catalog-modal");
  const dim = document.getElementById("cat-dimension").value;
  const groupSel = document.getElementById("cat-group-select").value;
  let groupCode = groupSel;
  let groupName = "";
  if (groupSel === "__new__") {
    groupCode = document.getElementById("cat-new-group-code").value.trim().toUpperCase();
    groupName = document.getElementById("cat-new-group-name").value.trim();
    if (!groupCode || !groupName) {
      msg.className = "msg err";
      msg.textContent = "请填写新建二级编码与二级分类名称";
      return;
    }
  } else {
    const matchSp = adminState.catalog.find((s) => s.dimension === dim && (s.group_code || s.id) === groupSel);
    groupName = matchSp?.group_name || groupSel;
  }

  const fd = new FormData();
  const existingId = document.getElementById("cat-id").value.trim();
  if (existingId) fd.append("id", existingId);
  fd.append("dimension", dim);
  fd.append("group_code", groupCode);
  fd.append("group_name", groupName);
  fd.append("scenario", document.getElementById("cat-scenario").value.trim());
  fd.append("name", document.getElementById("cat-name").value.trim());
  fd.append("default_count", document.getElementById("cat-default-count").value || "100");
  fd.append("default_sample_mode", document.getElementById("cat-default-mode").value);
  fd.append("threshold", document.getElementById("cat-threshold").value || "95");
  fd.append("risk_level", document.getElementById("cat-risk-level").value);
  fd.append("judge_prompt", document.getElementById("cat-judge-prompt").value.trim());
  fd.append("judge_prompt_present", "1");
  const file = document.getElementById("cat-file").files?.[0];
  if (file) fd.append("file", file);

  btn.disabled = true;
  msg.className = "msg";
  msg.textContent = "正在保存配置并校验题库...";
  try {
    const res = await api("/api/admin/catalog", { method: "POST", body: fd });
    const savedId = res.spec.id;
    adminState.collapsedNodes.delete(`l1:${dim}`);
    adminState.collapsedNodes.delete(`l2:${groupCode}`);
    delete adminState.cardState[savedId];
    delete adminState.lockedSelections[savedId];
    await Promise.all([loadInfo(), loadJudgeRules()]);
    if (res.summary) {
      adminState.cardState[savedId].enabled = true;
      syncAllTreeCheckboxes();
    }
    closeCatalogModal();
    alert(`已保存「${res.spec.name}」${res.summary ? `并成功导入 ${res.summary.total} 题` : ""}`);
  } catch (err) {
    msg.className = "msg err";
    msg.textContent = "✗ " + err.message;
  } finally {
    btn.disabled = false;
  }
});

async function deleteCustomSpec(dt) {
  const sp = getSpec(dt);
  if (!confirm(`确定删除自定义测试项「${sp.name}」及其上传的明文题库？`)) return;
  try {
    await api(`/api/admin/catalog?id=${encodeURIComponent(dt)}`, { method: "DELETE" });
    delete adminState.cardState[dt];
    delete adminState.summaries[dt];
    delete adminState.lockedSelections[dt];
    await Promise.all([loadInfo(), loadJudgeRules()]);
  } catch (err) {
    alert("删除失败: " + err.message);
  }
}

async function init() {
  await Promise.all([loadInfo(), loadBatches(), loadJudgeRules()]);
}
init();
