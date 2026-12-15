(() => {
  "use strict";

  const state = {
    audit: [],
    snapshots: [],
    approvals: [],
    policy: [],
    memory: [],
    status: null,
  };

  const fragment = new URLSearchParams(window.location.hash.slice(1));
  const fragmentToken = fragment.get("token");
  if (fragmentToken) {
    sessionStorage.setItem("aibox_api_token", fragmentToken);
    history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
  }
  const apiToken = sessionStorage.getItem("aibox_api_token") || "";

  // --- Helpers ---
  async function api(path, options = {}) {
    const headers = {
      "Content-Type": "application/json",
      ...(options.headers || {}),
      ...(apiToken ? { Authorization: `Bearer ${apiToken}` } : {}),
    };
    const res = await fetch(path, {
      ...options,
      headers,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      const msg = data.error || data.message || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 3600);
  }

  function riskBadge(risk) {
    const r = String(risk || "Low").toLowerCase();
    if (r === "high") return `<span class="badge badge-danger">High Risk</span>`;
    if (r === "medium") return `<span class="badge badge-warning">Medium Risk</span>`;
    return `<span class="badge badge-success">Low Risk</span>`;
  }

  function decisionBadge(decision) {
    const d = String(decision || "").toLowerCase();
    if (d.includes("deny") || d.includes("denied") || d.includes("block")) {
      return `<span class="badge badge-danger">${escapeHtml(decision)}</span>`;
    }
    if (d.includes("pending") || d.includes("ask") || d.includes("pause")) {
      return `<span class="badge badge-warning">${escapeHtml(decision)}</span>`;
    }
    if (d.includes("allow") || d.includes("approv") || d.includes("undo") || d.includes("ok")) {
      return `<span class="badge badge-success">${escapeHtml(decision)}</span>`;
    }
    return `<span class="badge badge-neutral">${escapeHtml(decision || "—")}</span>`;
  }

  function formatUptime(secs) {
    if (secs === undefined || secs === null || isNaN(secs)) return "—";
    const s = Math.floor(Number(secs));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const rem = s % 60;
    if (h > 0) return `${h}h ${m}m ${rem}s`;
    if (m > 0) return `${m}m ${rem}s`;
    return `${rem}s`;
  }

  function extractList(data, keys) {
    if (Array.isArray(data)) return data;
    if (data && typeof data === "object") {
      for (const k of keys) {
        if (Array.isArray(data[k])) return data[k];
      }
    }
    return [];
  }

  // --- Tab Navigation ---
  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tabName}`);
    });
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // --- Data Loaders ---
  async function loadStatus() {
    const healthBadge = document.getElementById("health-badge");
    try {
      const s = await api("/api/status");
      state.status = s;
      healthBadge.textContent = "Online";
      healthBadge.className = "badge badge-success";

      const routerMode = s.model_mode || s.router_mode || s.model_router || s.router || s.model || "demo";
      document.getElementById("router-badge").textContent = `Router: ${routerMode}`;
      document.getElementById("console-router-badge").textContent = routerMode;

      const uptime = s.uptime_secs ?? s.uptime_seconds ?? s.uptime;
      document.getElementById("uptime-badge").textContent = `Uptime: ${formatUptime(uptime)}`;

      const counts = s.counts || s;
      document.getElementById("stat-audit").textContent = counts.audit_count ?? counts.audit ?? state.audit.length ?? 0;
      document.getElementById("stat-approvals").textContent = counts.approvals_pending ?? counts.pending_approvals ?? counts.approvals_count ?? counts.approvals ?? state.approvals.length ?? 0;
      document.getElementById("stat-snapshots").textContent = counts.snapshots_count ?? counts.snapshots ?? state.snapshots.length ?? 0;
      document.getElementById("stat-memory").textContent = counts.memory_count ?? counts.memory ?? state.memory.length ?? 0;
    } catch {
      healthBadge.textContent = "Offline";
      healthBadge.className = "badge badge-danger";
    }
  }

  async function loadApprovals() {
    const container = document.getElementById("approvals-list");
    try {
      const data = await api("/api/approvals");
      const items = extractList(data, ["approvals", "pending", "items"]);
      state.approvals = items;

      const pendingCount = items.filter((a) => !a.status || String(a.status).toLowerCase() === "pending").length;
      const pill = document.getElementById("tab-approvals-count");
      pill.textContent = pendingCount;
      pill.classList.toggle("hidden", pendingCount === 0);

      if (items.length === 0) {
        container.innerHTML = `<div class="empty-state">No pending high-risk approvals.</div>`;
        return;
      }

      container.innerHTML = items
        .map((item) => {
          const id = item.id || item.approval_id || "";
          const action = item.description || item.action || item.prompt || "High-risk action";
          const risk = item.risk || "High";
          const status = item.status || "Pending";
          const isPending = String(status).toLowerCase() === "pending";
          const ts = item.timestamp || item.created_at || "";

          return `
            <div class="item-card">
              <div class="item-main">
                <div class="item-title">${escapeHtml(action)}</div>
                <div class="item-meta">
                  <span class="mono">ID: ${escapeHtml(id)}</span>
                  ${riskBadge(risk)}
                  ${decisionBadge(status)}
                  ${ts ? `<span>${escapeHtml(ts)}</span>` : ""}
                </div>
              </div>
              <div class="item-actions">
                ${
                  isPending
                    ? `<button class="btn btn-success btn-sm" data-decide="true" data-id="${escapeHtml(id)}">Approve</button>
                       <button class="btn btn-danger btn-sm" data-decide="false" data-id="${escapeHtml(id)}">Deny</button>`
                    : `<span class="muted">${escapeHtml(status)}</span>`
                }
              </div>
            </div>
          `;
        })
        .join("");

      container.querySelectorAll("[data-decide]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.dataset.id;
          const approved = btn.dataset.decide === "true";
          btn.disabled = true;
          try {
            await api(`/api/approvals/${encodeURIComponent(id)}/decide`, {
              method: "POST",
              body: JSON.stringify({ approved }),
            });
            showToast(`Approval ${id} ${approved ? "approved" : "denied"}`, approved ? "success" : "warning");
            await refreshAll();
          } catch (err) {
            showToast(`Decision failed: ${err.message}`, "error");
            btn.disabled = false;
          }
        });
      });
    } catch (err) {
      container.innerHTML = `<div class="empty-state">Failed to load approvals: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function loadPolicy() {
    const tbody = document.getElementById("policy-table-body");
    try {
      const data = await api("/api/policy");
      const rules = extractList(data, ["rules", "policy", "items"]);
      state.policy = rules;

      if (rules.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">No policy rules reported.</td></tr>`;
        return;
      }

      tbody.innerHTML = rules
        .map((r) => {
          const name = r.action || r.pattern || r.name || r.rule || "—";
          const risk = r.risk || r.level || "Low";
          const decision = r.decision || r.effect || r.mode || "Allow";
          const desc = r.description || r.reason || "";
          return `
            <tr>
              <td class="mono">${escapeHtml(name)}</td>
              <td>${riskBadge(risk)}</td>
              <td>${decisionBadge(decision)}</td>
              <td>${escapeHtml(desc)}</td>
            </tr>
          `;
        })
        .join("");
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Failed to load policy: ${escapeHtml(err.message)}</td></tr>`;
    }
  }

  function renderAudit() {
    const container = document.getElementById("audit-timeline");
    const filter = (document.getElementById("audit-filter-input").value || "").trim().toLowerCase();
    const items = state.audit
      .slice()
      .reverse()
      .filter((entry) => {
        if (!filter) return true;
        return JSON.stringify(entry).toLowerCase().includes(filter);
      });

    if (items.length === 0) {
      container.innerHTML = `<div class="empty-state">No matching audit entries.</div>`;
      return;
    }

    container.innerHTML = items
      .map((entry) => {
        const action = entry.summary || entry.action || entry.message || "Action";
        const risk = entry.risk || "Low";
        const decision = entry.decision || entry.status || "Logged";
        const ts = entry.timestamp || entry.time || "";
        const snapId = entry.snapshot_id || "";

        return `
          <div class="item-card">
            <div class="item-main">
              <div class="item-title">${escapeHtml(action)}</div>
              <div class="item-meta">
                ${ts ? `<span>${escapeHtml(ts)}</span>` : ""}
                ${riskBadge(risk)}
                ${decisionBadge(decision)}
                ${snapId ? `<span class="mono">Snapshot: ${escapeHtml(snapId)}</span>` : ""}
              </div>
            </div>
            <div class="item-actions">
              ${
                snapId
                  ? `<button class="btn btn-warning btn-sm" data-undo="${escapeHtml(snapId)}">Undo</button>`
                  : ""
              }
            </div>
          </div>
        `;
      })
      .join("");

    container.querySelectorAll("[data-undo]").forEach((btn) => {
      btn.addEventListener("click", () => performUndo(btn.dataset.undo, btn));
    });
  }

  async function loadAudit() {
    try {
      const data = await api("/api/audit");
      state.audit = extractList(data, ["entries", "audit", "logs", "items"]);
      renderAudit();
    } catch (err) {
      document.getElementById("audit-timeline").innerHTML = `<div class="empty-state">Failed to load audit log: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function loadSnapshots() {
    const container = document.getElementById("snapshots-list");
    try {
      const data = await api("/api/snapshots");
      const items = extractList(data, ["snapshots", "items"]);
      state.snapshots = items;

      if (items.length === 0) {
        container.innerHTML = `<div class="empty-state">No snapshots created yet.</div>`;
        return;
      }

      container.innerHTML = items
        .slice()
        .reverse()
        .map((snap) => {
          const id = typeof snap === "string" ? snap : snap.id || snap.snapshot_id || "";
          const target = typeof snap === "object" ? snap.target_path || snap.target || snap.path || snap.file || "" : "";
          const ts = typeof snap === "object" ? snap.created_at || snap.timestamp || "" : "";
          const rolledBack = typeof snap === "object" && Boolean(snap.rolled_back);

          return `
            <div class="item-card">
              <div class="item-main">
                <div class="item-title mono">${escapeHtml(id)}</div>
                <div class="item-meta">
                  ${target ? `<span>Target: <span class="mono">${escapeHtml(target)}</span></span>` : ""}
                  ${ts ? `<span>${escapeHtml(ts)}</span>` : ""}
                  ${rolledBack ? `<span class="badge badge-neutral">Rolled back</span>` : ""}
                </div>
              </div>
              <div class="item-actions">
                ${
                  rolledBack
                    ? `<span class="muted">Restored</span>`
                    : `<button class="btn btn-warning btn-sm" data-undo="${escapeHtml(id)}">Undo</button>`
                }
              </div>
            </div>
          `;
        })
        .join("");

      container.querySelectorAll("[data-undo]").forEach((btn) => {
        btn.addEventListener("click", () => performUndo(btn.dataset.undo, btn));
      });
    } catch (err) {
      container.innerHTML = `<div class="empty-state">Failed to load snapshots: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function performUndo(snapshotId, btn) {
    if (!snapshotId) return;
    if (btn) btn.disabled = true;
    try {
      const res = await api(`/api/undo/${encodeURIComponent(snapshotId)}`, { method: "POST" });
      showToast(res.message || `Rolled back snapshot ${snapshotId}`, "success");
      await refreshAll();
    } catch (err) {
      showToast(`Undo failed: ${err.message}`, "error");
      if (btn) btn.disabled = false;
    }
  }

  function renderMemory() {
    const tbody = document.getElementById("memory-table-body");
    const q = (document.getElementById("memory-search-input").value || "").trim().toLowerCase();
    const items = state.memory.filter((m) => {
      if (!q) return true;
      return `${m.key || ""} ${m.value || ""}`.toLowerCase().includes(q);
    });

    if (items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="3" class="empty-cell">No encrypted memory entries found.</td></tr>`;
      return;
    }

    tbody.innerHTML = items
      .map((m) => {
        const ts = m.timestamp || m.updated_at || m.created_at || "—";
        return `
          <tr>
            <td class="mono">${escapeHtml(m.key)}</td>
            <td>${escapeHtml(m.value)}</td>
            <td class="muted">${escapeHtml(ts)}</td>
          </tr>
        `;
      })
      .join("");
  }

  async function loadMemory() {
    try {
      const data = await api("/api/memory");
      state.memory = extractList(data, ["entries", "memory", "items"]);
      renderMemory();
    } catch (err) {
      document.getElementById("memory-table-body").innerHTML = `<tr><td colspan="3" class="empty-cell">Failed to load memory: ${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function refreshAll() {
    await Promise.all([loadApprovals(), loadPolicy(), loadAudit(), loadSnapshots(), loadMemory()]);
    await loadStatus();
  }

  // --- Event Listeners ---
  document.getElementById("refresh-all-btn").addEventListener("click", refreshAll);
  document.getElementById("refresh-approvals-btn").addEventListener("click", () => {
    loadApprovals();
    loadPolicy();
    loadStatus();
  });
  document.getElementById("refresh-audit-btn").addEventListener("click", () => {
    loadAudit();
    loadSnapshots();
    loadStatus();
  });
  document.getElementById("refresh-memory-btn").addEventListener("click", () => {
    loadMemory();
    loadStatus();
  });

  document.getElementById("audit-filter-input").addEventListener("input", renderAudit);
  document.getElementById("memory-search-input").addEventListener("input", renderMemory);

  document.querySelectorAll(".chip-btn").forEach((chip) => {
    chip.addEventListener("click", () => {
      const input = document.getElementById("prompt-input");
      input.value = chip.dataset.prompt || "";
      input.focus();
    });
  });

  document.getElementById("prompt-input").addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      document.getElementById("agent-form").requestSubmit();
    }
  });

  document.getElementById("goto-approvals-btn").addEventListener("click", () => {
    switchTab("approvals");
  });

  document.getElementById("agent-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const promptEl = document.getElementById("prompt-input");
    const btn = document.getElementById("run-agent-btn");
    const prompt = promptEl.value.trim();
    if (!prompt) return;

    btn.disabled = true;
    btn.textContent = "Running...";

    try {
      const res = await api("/api/agent/run", {
        method: "POST",
        body: JSON.stringify({ prompt }),
      });

      const card = document.getElementById("agent-output-card");
      const badges = document.getElementById("agent-output-badges");
      const msgEl = document.getElementById("agent-output-message");
      const ctaEl = document.getElementById("agent-approval-cta");
      const rawEl = document.getElementById("agent-output-raw");

      card.classList.remove("hidden");
      const badgeList = [];
      if (res.risk) badgeList.push(riskBadge(res.risk));
      if (res.decision || res.status) badgeList.push(decisionBadge(res.decision || res.status));
      if (res.model_mode || res.router_mode || res.model) {
        badgeList.push(`<span class="badge badge-info">${escapeHtml(res.model_mode || res.router_mode || res.model)}</span>`);
      }
      if (res.snapshot_id) {
        badgeList.push(`<span class="badge badge-neutral mono">Snapshot: ${escapeHtml(res.snapshot_id)}</span>`);
      }
      badges.innerHTML = badgeList.join("");

      msgEl.textContent = res.reply || res.response || res.message || res.output || JSON.stringify(res);
      rawEl.textContent = JSON.stringify(res, null, 2);

      const needsApproval =
        Boolean(res.approval_id) ||
        String(res.status || res.decision || "").toLowerCase().includes("pending") ||
        String(res.status || res.decision || "").toLowerCase().includes("approval");
      ctaEl.classList.toggle("hidden", !needsApproval);

      showToast(needsApproval ? "Action paused for approval" : "Prompt executed", needsApproval ? "warning" : "success");
      await refreshAll();
    } catch (err) {
      showToast(`Agent error: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Prompt";
    }
  });

  document.getElementById("memory-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const keyEl = document.getElementById("memory-key");
    const valEl = document.getElementById("memory-value");
    const key = keyEl.value.trim();
    const value = valEl.value.trim();
    if (!key || !value) return;

    try {
      await api("/api/memory", {
        method: "POST",
        body: JSON.stringify({ key, value }),
      });
      keyEl.value = "";
      valEl.value = "";
      showToast(`Saved encrypted memory "${key}"`, "success");
      await loadMemory();
      await loadStatus();
    } catch (err) {
      showToast(`Memory save failed: ${err.message}`, "error");
    }
  });

  // Initial load
  refreshAll();
})();
