(function () {
  "use strict";

  const POLL_INTERVAL_MS = 5000;
  let csrfToken = "";
  let sessionReady = false;
  let pollEnabled = true;
  let loggingOut = false;
  let pollTimer = null;
  let refreshInFlight = false;
  let pendingRefresh = false;
  let listReqSeq = 0;
  let detailReqSeq = 0;
  let detailAbort = null;
  let currentCursor = "";
  let nextCursor = "";
  let selectedRef = "";
  let activeTab = "workspaces";
  let caps = {
    audit_ledger: false,
    audit_healthy: true,
    ops: { enabled: false, authorized: false, available: false },
    frame_preview: { enabled: false, authorized: false, available: false, require_breakglass_ticket: false },
    live: { enabled: false, authorized: false, available: false, allow_takeover: false, takeover_authorized: false, require_breakglass_ticket: false, supported_protocols: [] },
    playback: { enabled: false, authorized: false, available: false, allow_control: false, control_authorized: false, require_breakglass_ticket: false }
  };

  // Per-modal lifecycle state (M9, L5, R4)
  let modalSeq = 0;
  let modalAbort = null;
  let modalDisposers = [];
  let previousFocusEl = null;
  let appliedFilters = { state: "", isolation: "", capability: "", quarantined: "", anomaly: "" };

  const els = {
    liveDot: document.getElementById("live-dot"),
    postureLabel: document.getElementById("posture-label"),
    subject: document.getElementById("session-subject"),
    refreshBtn: document.getElementById("refresh-btn"),
    togglePollBtn: document.getElementById("toggle-poll-btn"),
    themeToggleBtn: document.getElementById("theme-toggle-btn"),
    logoutBtn: document.getElementById("logout-btn"),
    projBanner: document.getElementById("projection-banner"),
    errBanner: document.getElementById("error-banner"),
    okBanner: document.getElementById("success-banner"),
    kpiWS: document.getElementById("kpi-workspaces"),
    kpiWSSub: document.getElementById("kpi-workspaces-sub"),
    kpiSlots: document.getElementById("kpi-slots"),
    kpiSlotsSub: document.getElementById("kpi-slots-sub"),
    kpiWarm: document.getElementById("kpi-warmpool"),
    kpiWarmSub: document.getElementById("kpi-warmpool-sub"),
    kpiAnom: document.getElementById("kpi-anomalies"),
    kpiAnomSub: document.getElementById("kpi-anomalies-sub"),
    viewTabs: document.getElementById("view-tabs"),
    tabWorkspaces: document.getElementById("tab-workspaces"),
    tabOperations: document.getElementById("tab-operations"),
    activeCapsPills: document.getElementById("active-caps-pills"),
    workspacesPanel: document.getElementById("workspaces-panel"),
    operationsPanel: document.getElementById("operations-panel"),
    opsMeta: document.getElementById("ops-meta"),
    opsTbody: document.getElementById("operations-tbody"),
    listMeta: document.getElementById("list-meta"),
    filterForm: document.getElementById("filter-form"),
    filterState: document.getElementById("filter-state"),
    filterIso: document.getElementById("filter-isolation"),
    filterCap: document.getElementById("filter-capability"),
    filterQuar: document.getElementById("filter-quarantined"),
    filterAnom: document.getElementById("filter-anomaly"),
    resetBtn: document.getElementById("reset-filters-btn"),
    tbody: document.getElementById("workspaces-tbody"),
    firstPageBtn: document.getElementById("first-page-btn"),
    nextPageBtn: document.getElementById("next-page-btn"),
    backdrop: document.getElementById("drawer-backdrop"),
    drawer: document.getElementById("detail-drawer"),
    drawerTitle: document.getElementById("drawer-title"),
    drawerBody: document.getElementById("drawer-body"),
    closeDrawerBtn: document.getElementById("close-drawer-btn"),
    modalBackdrop: document.getElementById("modal-backdrop"),
    modal: document.getElementById("action-modal"),
    modalEyebrow: document.getElementById("modal-eyebrow"),
    modalTitle: document.getElementById("modal-title"),
    modalBody: document.getElementById("modal-body"),
    closeModalBtn: document.getElementById("close-modal-btn")
  };

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showError(msg) {
    els.errBanner.textContent = msg;
    els.errBanner.hidden = false;
  }

  function clearError() {
    els.errBanner.textContent = "";
    els.errBanner.hidden = true;
  }

  function showSuccess(msg) {
    if (!els.okBanner) return;
    els.okBanner.textContent = msg;
    els.okBanner.hidden = false;
  }

  function clearSuccess() {
    if (!els.okBanner) return;
    els.okBanner.textContent = "";
    els.okBanner.hidden = true;
  }

  function syncPollUI() {
    els.togglePollBtn.textContent = pollEnabled ? "Pause Auto-Refresh" : "Resume Auto-Refresh";
    if (els.liveDot) {
      els.liveDot.className = pollEnabled ? "dot live" : "dot";
    }
  }

  function stopPolling() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function schedulePoll() {
    stopPolling();
    if (loggingOut || !pollEnabled || document.hidden || !navigator.onLine) {
      return;
    }
    pollTimer = setTimeout(async function () {
      await refreshAll();
      schedulePoll();
    }, POLL_INTERVAL_MS);
  }

  async function apiGet(path, signal) {
    const resp = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      headers: { "Accept": "application/json" },
      signal: signal
    });
    if (resp.status === 401) {
      pollEnabled = false;
      stopPolling();
      window.location.assign("/login");
      return null;
    }
    if (!resp.ok) {
      const err = new Error("HTTP " + resp.status);
      err.status = resp.status;
      throw err;
    }
    return resp.json();
  }

  async function apiMutate(method, path, payload, signal) {
    const headers = { "X-CSRF-Token": csrfToken };
    const init = { method: method, credentials: "same-origin", headers: headers, signal: signal };
    if (payload !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(payload);
    }
    const resp = await fetch(path, init);
    if (resp.status === 401) {
      pollEnabled = false;
      stopPolling();
      window.location.assign("/login");
      return null;
    }
    if (resp.status === 204) {
      return {};
    }
    const data = await resp.json().catch(function () { return {}; });
    if (!resp.ok) {
      const err = new Error((data && data.message) ? data.message : ("HTTP " + resp.status));
      err.status = resp.status;
      err.code = data && data.code;
      throw err;
    }
    return data;
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let val = n;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    const label = idx === 0 ? String(Math.round(val)) : val.toFixed(val >= 10 ? 1 : 2);
    return label + " " + units[idx];
  }

  function formatIdle(sec) {
    const s = Number(sec || 0);
    if (!Number.isFinite(s) || s < 0) return "-";
    if (s < 60) return s + "s";
    const m = Math.floor(s / 60);
    const rem = s % 60;
    if (m < 60) return m + "m " + rem + "s";
    const h = Math.floor(m / 60);
    return h + "h " + (m % 60) + "m";
  }

  function formatDurationMS(ms) {
    const s = Math.round(Number(ms || 0) / 1000);
    return formatIdle(s);
  }

  function formatShortTime(iso) {
    if (!iso) return "";
    const idx = iso.indexOf("T");
    if (idx === -1) return iso;
    const t = iso.slice(idx + 1).replace("Z", "");
    const dot = t.indexOf(".");
    return (dot === -1 ? t : t.slice(0, dot)) + " UTC";
  }

  function syncCapabilitiesUI() {
    const activeNames = [];
    if (caps.ops && caps.ops.available) activeNames.push("Ops");
    if (caps.frame_preview && caps.frame_preview.available) activeNames.push("Frame");
    if (caps.live && caps.live.available) activeNames.push(caps.live.takeover_authorized ? "Live + Takeover" : "Live View");
    if (caps.playback && caps.playback.available) activeNames.push(caps.playback.control_authorized ? "Record + Playback" : "Playback");

    if (els.postureLabel) {
      els.postureLabel.textContent = activeNames.length ? ("Modular Ops · " + activeNames.join(" · ")) : "Read-Only · Sanitized";
    }
    if (els.viewTabs) {
      const showTabs = Boolean(caps.audit_ledger || activeNames.length > 0);
      els.viewTabs.hidden = !showTabs;
      if (!showTabs && activeTab !== "workspaces") {
        switchTab("workspaces");
      }
    }
    if (els.activeCapsPills) {
      clearNode(els.activeCapsPills);
      activeNames.forEach(function (name) {
        const pill = document.createElement("span");
        pill.className = "pill";
        pill.textContent = name;
        els.activeCapsPills.appendChild(pill);
      });
      if (caps.audit_ledger && caps.audit_healthy === false) {
        els.activeCapsPills.appendChild(makeBadge("audit log degraded", "bad"));
      }
    }
  }

  function switchTab(tab) {
    activeTab = tab;
    const isWS = tab === "workspaces";
    els.tabWorkspaces.classList.toggle("active", isWS);
    els.tabWorkspaces.setAttribute("aria-selected", isWS ? "true" : "false");
    els.tabOperations.classList.toggle("active", !isWS);
    els.tabOperations.setAttribute("aria-selected", !isWS ? "true" : "false");
    els.workspacesPanel.hidden = !isWS;
    els.operationsPanel.hidden = isWS;
    if (!isWS) {
      refreshOperations();
    }
  }

  async function refreshOperations() {
    if (!sessionReady || !els.opsTbody) return;
    try {
      const data = await apiGet("/api/v1/operations?limit=100");
      if (!data) return;
      renderOperations(data);
    } catch (err) {
      showError("Unable to load operations audit ledger (" + (err ? err.message : "unknown error") + ").");
    }
  }

  function renderOperations(data) {
    clearNode(els.opsTbody);
    els.opsMeta.textContent = "Recorded " + (data.total || 0);
    if (!data.items || data.items.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "empty-cell";
      td.textContent = "No audited operations recorded yet.";
      tr.appendChild(td);
      els.opsTbody.appendChild(tr);
      return;
    }
    data.items.forEach(function (op) {
      const tr = document.createElement("tr");
      const tdTime = document.createElement("td");
      tdTime.className = "mono-text";
      tdTime.textContent = formatShortTime(op.timestamp);

      const tdActor = document.createElement("td");
      tdActor.className = "mono-text";
      tdActor.textContent = op.actor_subject || "-";

      const tdCap = document.createElement("td");
      const capChip = document.createElement("span");
      capChip.className = "cap-chip";
      capChip.textContent = op.capability || "-";
      tdCap.appendChild(capChip);

      const tdAct = document.createElement("td");
      tdAct.className = "mono-text";
      tdAct.textContent = op.action || "-";

      const tdTarget = document.createElement("td");
      tdTarget.className = "mono-text";
      tdTarget.textContent = op.slot_ref || op.recording_ref || op.resource_ref || op.session_id || "-";

      const tdReason = document.createElement("td");
      tdReason.textContent = op.ticket_id ? ("[" + op.ticket_id + "] " + (op.reason || "")) : (op.reason || "-");

      const tdOutcome = document.createElement("td");
      const variant = op.outcome === "succeeded" ? "ok" : (op.outcome === "conflict" ? "warn" : "bad");
      tdOutcome.appendChild(makeBadge(op.outcome || "unknown", variant));

      tr.append(tdTime, tdActor, tdCap, tdAct, tdTarget, tdReason, tdOutcome);
      els.opsTbody.appendChild(tr);
    });
  }

  function renderProjectionBanner(proj) {
    clearNode(els.projBanner);
    if (!proj) {
      els.projBanner.hidden = true;
      return;
    }
    const cov = proj.coverage || { expected_sources: 0, available_sources: 0 };
    const isWarn = proj.freshness !== "fresh" || proj.completeness !== "complete" || proj.truncated;
    els.projBanner.className = isWarn ? "status-strip status-warn" : "status-strip status-ok";

    const dot = document.createElement("span");
    dot.className = isWarn ? "dot warn" : "dot ok";
    els.projBanner.appendChild(dot);

    const segments = [
      "Projection " + proj.freshness + " · " + proj.completeness,
      "Sources " + cov.available_sources + "/" + cov.expected_sources,
      "Rev " + proj.revision
    ];
    if (proj.as_of) {
      segments.push(formatShortTime(proj.as_of));
    }
    if (proj.truncated) {
      segments.push("TRUNCATED (bounded snapshot)");
    }

    segments.forEach(function (text, i) {
      if (i > 0) {
        const sep = document.createElement("span");
        sep.className = "status-sep";
        sep.textContent = "|";
        els.projBanner.appendChild(sep);
      }
      const sp = document.createElement("span");
      sp.textContent = text;
      els.projBanner.appendChild(sp);
    });
    els.projBanner.hidden = false;
  }

  function renderOverview(data) {
    renderProjectionBanner(data.projection);
    els.kpiWS.textContent = String(data.workspaces_total);
    els.kpiWSSub.textContent = formatCounts(data.workspaces_by_state, "No workspaces");
    els.kpiSlots.textContent = String(data.slots_total);
    els.kpiSlotsSub.textContent = formatCounts(data.slots_by_capability, "No active slots");
    if (data.warm_pool && data.warm_pool.available) {
      els.kpiWarm.textContent = String(data.warm_pool.total_ready) + " ready";
      els.kpiWarmSub.textContent = "Hits " + data.warm_pool.claim_hits + " · Cold " + data.warm_pool.cold_fallbacks + " · Err " + data.warm_pool.create_errors;
    } else {
      els.kpiWarm.textContent = "Inactive";
      els.kpiWarmSub.textContent = "On-demand 0/0 mode";
    }
    els.kpiAnom.textContent = String(data.anomaly_workspaces) + " / " + String(data.quarantined_slots);
    els.kpiAnomSub.textContent = "Anomalous WS · Quarantined (" + data.quarantined_running + " running)";
  }

  function formatCounts(mapObj, emptyText) {
    if (!mapObj) return emptyText;
    const entries = Object.keys(mapObj).sort().map(function (k) {
      return k + ": " + mapObj[k];
    });
    return entries.length ? entries.join(" · ") : emptyText;
  }

  function makeBadge(text, variant) {
    const span = document.createElement("span");
    span.className = "tag tag-" + variant;
    const dot = document.createElement("span");
    dot.className = "dot" + (variant === "ok" ? " ok" : (variant === "warn" ? " warn" : (variant === "bad" ? " bad" : "")));
    const label = document.createElement("span");
    label.textContent = text;
    span.append(dot, label);
    return span;
  }

  function stateVariant(state, anomaly) {
    if (state === "ready") return "ok";
    if (state === "creating" || state === "destroying" || state === "draining") return "warn";
    if (anomaly || state === "failed" || state === "outcome_unknown") return "bad";
    return "muted";
  }

  function healthVariant(h) {
    if (h === "healthy") return "ok";
    if (h === "quarantined" || h === "degraded") return "bad";
    return "muted";
  }

  function renderWorkspaceList(data) {
    clearNode(els.tbody);
    nextCursor = data.next_cursor || "";
    els.firstPageBtn.disabled = currentCursor === "";
    els.nextPageBtn.disabled = nextCursor === "";
    const revSuffix = (data.projection && data.projection.revision !== undefined) ? (" · Rev " + data.projection.revision) : "";
    els.listMeta.textContent = "Matched " + data.total_matched + " (showing " + (data.items ? data.items.length : 0) + ")" + revSuffix;

    if (!data.items || data.items.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 10;
      td.className = "empty-cell";
      td.textContent = "No workspaces match the current filters.";
      tr.appendChild(td);
      els.tbody.appendChild(tr);
      return;
    }

    data.items.forEach(function (ws) {
      const tr = document.createElement("tr");
      tr.className = "clickable-row" + (ws.resource_ref === selectedRef && !els.drawer.hidden ? " selected-row" : "");
      tr.dataset.ref = ws.resource_ref;
      tr.tabIndex = 0;
      tr.setAttribute("role", "button");
      tr.setAttribute("aria-label", "Inspect workspace " + ws.resource_ref);
      tr.addEventListener("click", function () { openDetail(ws.resource_ref); });
      tr.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          openDetail(ws.resource_ref);
        }
      });

      const tdRef = document.createElement("td");
      const code = document.createElement("span");
      code.className = "ref-code";
      code.textContent = ws.resource_ref;
      tdRef.appendChild(code);

      const tdTenant = document.createElement("td");
      tdTenant.className = "mono-text";
      tdTenant.textContent = ws.tenant_alias;

      const tdState = document.createElement("td");
      tdState.appendChild(makeBadge(ws.state, stateVariant(ws.state, ws.anomaly)));

      const tdHealth = document.createElement("td");
      tdHealth.appendChild(makeBadge(ws.health_status, healthVariant(ws.health_status)));

      const tdIso = document.createElement("td");
      tdIso.textContent = ws.isolation_profile;

      const tdCaps = document.createElement("td");
      if (ws.capabilities && ws.capabilities.length) {
        const wrap = document.createElement("div");
        wrap.className = "cap-list";
        ws.capabilities.forEach(function (cap) {
          const chip = document.createElement("span");
          chip.className = "cap-chip";
          chip.textContent = cap;
          wrap.appendChild(chip);
        });
        tdCaps.appendChild(wrap);
      } else {
        tdCaps.className = "muted";
        tdCaps.textContent = "-";
      }

      const tdSlots = document.createElement("td");
      tdSlots.className = "num mono-text";
      tdSlots.textContent = ws.ready_slot_count + " / " + ws.slot_count;

      const tdEgress = document.createElement("td");
      tdEgress.className = "mono-text";
      tdEgress.textContent = ws.egress_policy_alias;

      const tdIdle = document.createElement("td");
      tdIdle.className = "num mono-text";
      tdIdle.textContent = formatIdle(ws.max_idle_seconds);

      const tdGen = document.createElement("td");
      tdGen.className = "num mono-text";
      tdGen.textContent = "g" + ws.workspace_generation + " / r" + ws.revision;

      tr.append(tdRef, tdTenant, tdState, tdHealth, tdIso, tdCaps, tdSlots, tdEgress, tdIdle, tdGen);
      els.tbody.appendChild(tr);
    });
  }

  function highlightSelectedRow() {
    const rows = els.tbody.querySelectorAll("tr[data-ref]");
    rows.forEach(function (r) {
      if (selectedRef && !els.drawer.hidden && r.dataset.ref === selectedRef) {
        r.classList.add("selected-row");
      } else {
        r.classList.remove("selected-row");
      }
    });
  }

  function buildWorkspaceListURL() {
    const params = new URLSearchParams();
    if (appliedFilters.state) params.set("state", appliedFilters.state);
    if (appliedFilters.isolation) params.set("isolation_profile", appliedFilters.isolation);
    if (appliedFilters.capability) params.set("capability", appliedFilters.capability);
    if (appliedFilters.quarantined) params.set("quarantined", appliedFilters.quarantined);
    if (appliedFilters.anomaly) params.set("anomaly", appliedFilters.anomaly);
    params.set("limit", "50");
    if (currentCursor) params.set("cursor", currentCursor);
    return "/api/v1/workspaces?" + params.toString();
  }

  function addKVRow(list, key, val) {
    const row = document.createElement("div");
    row.className = "kv-row";
    const dt = document.createElement("dt");
    dt.textContent = key;
    const dd = document.createElement("dd");
    dd.textContent = String(val);
    row.append(dt, dd);
    list.appendChild(row);
  }

  function addSlotAttr(grid, label, val) {
    const item = document.createElement("div");
    item.className = "slot-kv-item";
    const l = document.createElement("span");
    l.className = "slot-kv-label";
    l.textContent = label;
    const v = document.createElement("span");
    v.className = "slot-kv-val";
    v.textContent = String(val);
    item.append(l, v);
    grid.appendChild(item);
  }

  function abortPendingDetail() {
    if (detailAbort) {
      detailAbort.abort();
      detailAbort = null;
    }
  }

  function closeDetail() {
    abortPendingDetail();
    detailReqSeq++;
    selectedRef = "";
    els.drawer.hidden = true;
    if (els.backdrop) els.backdrop.hidden = true;
    highlightSelectedRow();
  }

  // Per-modal lifecycle manager: guarantees clean disposal of Blob URLs, WS
  // connections, timers, video elements, and late async promises (M9, L5, R4).
  function registerModalDisposer(fn) {
    modalDisposers.push(fn);
  }

  function disposeModal() {
    modalSeq++;
    if (modalAbort) {
      modalAbort.abort();
      modalAbort = null;
    }
    while (modalDisposers.length > 0) {
      const fn = modalDisposers.pop();
      try { fn(); } catch (_ignored) {}
    }
  }

  function closeModal() {
    disposeModal();
    clearNode(els.modalBody);
    els.modal.hidden = true;
    els.modalBackdrop.hidden = true;
    if (previousFocusEl && typeof previousFocusEl.focus === "function") {
      try { previousFocusEl.focus(); } catch (_ignored) {}
    }
    previousFocusEl = null;
  }

  function openModal(eyebrow, title) {
    disposeModal();
    previousFocusEl = document.activeElement;
    modalAbort = (typeof AbortController !== "undefined") ? new AbortController() : null;
    const mySeq = modalSeq;
    const mySignal = modalAbort ? modalAbort.signal : undefined;
    clearNode(els.modalBody);
    els.modalEyebrow.textContent = eyebrow;
    els.modalTitle.textContent = title;
    els.modalBackdrop.hidden = false;
    els.modal.hidden = false;
    return { seq: mySeq, signal: mySignal, isCurrent: function () { return mySeq === modalSeq && !els.modal.hidden; } };
  }

  function appendTextField(form, labelText, placeholder, required) {
    const label = document.createElement("label");
    label.className = "modal-field";
    const span = document.createElement("span");
    span.textContent = labelText;
    const input = document.createElement("input");
    input.className = "control";
    input.type = "text";
    input.placeholder = placeholder;
    input.required = Boolean(required);
    label.append(span, input);
    form.appendChild(label);
    return input;
  }

  // --- Phase 2A: Fenced Emergency Ops Modal ---

  function openOpsModal(cfg) {
    const ctx = openModal("Fenced Emergency Operation", cfg.title);
    const info = document.createElement("div");
    info.className = "alert alert-warn";
    info.textContent = cfg.warning;
    els.modalBody.appendChild(info);

    const form = document.createElement("form");
    form.className = "modal-form";

    const reasonInput = appendTextField(form, "Audit Reason (8..256 chars; never enter secrets or raw paths)", "e.g. Emergency revoke due to runaway browser slot", true);
    reasonInput.minLength = 8;
    reasonInput.maxLength = 256;

    let confirmInput = null;
    if (cfg.requireConfirmRef) {
      confirmInput = appendTextField(form, "Type exact resource_ref (" + cfg.requireConfirmRef + ") to confirm", cfg.requireConfirmRef, true);
    }

    const errBox = document.createElement("div");
    errBox.className = "alert alert-destructive";
    errBox.hidden = true;
    form.appendChild(errBox);

    const footer = document.createElement("div");
    footer.className = "modal-footer";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", closeModal);

    const submitBtn = document.createElement("button");
    submitBtn.type = "submit";
    submitBtn.className = cfg.destructive ? "btn btn-destructive" : "btn btn-primary";
    submitBtn.textContent = cfg.submitLabel;
    footer.append(cancelBtn, submitBtn);
    form.appendChild(footer);

    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      errBox.hidden = true;
      const body = Object.assign({}, cfg.payload, { reason: reasonInput.value.trim() });
      if (confirmInput) {
        body.confirm_resource_ref = confirmInput.value.trim();
      }
      submitBtn.disabled = true;
      try {
        const res = await apiMutate("POST", cfg.path, body, ctx.signal);
        if (!res || !ctx.isCurrent()) return;
        closeModal();
        showSuccess("Action " + (res.action || cfg.title) + " completed (op_id: " + (res.op_id || "-") + ").");
        if (cfg.closeDetailOnSuccess) {
          closeDetail();
        }
        refreshAll();
        if (activeTab === "operations") refreshOperations();
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        errBox.textContent = err ? err.message : "Operation failed.";
        errBox.hidden = false;
      } finally {
        if (ctx.isCurrent()) submitBtn.disabled = false;
      }
    });

    els.modalBody.appendChild(form);
    reasonInput.focus();
  }

  // --- Phase 2B: On-Demand Frame Preview Modal ---

  function openFramePreviewModal(ws, sl) {
    const ctx = openModal("On-Demand Frame Preview", sl.capability_type + " · " + sl.slot_ref);
    let localBlobURL = "";
    registerModalDisposer(function () {
      if (localBlobURL) {
        URL.revokeObjectURL(localBlobURL);
        localBlobURL = "";
      }
    });

    const notice = document.createElement("div");
    notice.className = "alert alert-warn";
    notice.textContent = "On-demand single keyframe capture (zero background thumbnail wall). Audited in the Operations Ledger.";
    els.modalBody.appendChild(notice);

    const form = document.createElement("form");
    form.className = "modal-form";

    const reasonInput = appendTextField(form, "Audit Reason (8..256 chars; never enter secrets)", "e.g. Inspect graphical state during incident triage", true);
    reasonInput.minLength = 8;
    reasonInput.maxLength = 256;
    let ticketInput = null;
    if (caps.frame_preview && caps.frame_preview.require_breakglass_ticket) {
      ticketInput = appendTextField(form, "Break-Glass Ticket ID", "e.g. INC-2026-1042", true);
    }

    const errBox = document.createElement("div");
    errBox.className = "alert alert-destructive";
    errBox.hidden = true;
    form.appendChild(errBox);

    const previewBox = document.createElement("div");
    previewBox.className = "frame-preview-box";
    previewBox.hidden = true;
    const img = document.createElement("img");
    img.className = "frame-preview-img";
    img.alt = "Sanitized on-demand slot frame preview";
    const meta = document.createElement("p");
    meta.className = "muted";
    previewBox.append(img, meta);

    const footer = document.createElement("div");
    footer.className = "modal-footer";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn";
    closeBtn.textContent = "Close";
    closeBtn.addEventListener("click", closeModal);
    const capBtn = document.createElement("button");
    capBtn.type = "submit";
    capBtn.className = "btn btn-primary";
    capBtn.textContent = "Capture Frame";
    footer.append(closeBtn, capBtn);
    form.appendChild(footer);

    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      errBox.hidden = true;
      capBtn.disabled = true;
      try {
        const payload = { format: "png", max_width: 1280, reason: reasonInput.value.trim() };
        if (ticketInput) {
          payload.ticket_id = ticketInput.value.trim();
          ticketInput.value = "";
        }
        const resp = await fetch("/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/frame-preview", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
          body: JSON.stringify(payload),
          signal: ctx.signal
        });
        if (resp.status === 401) {
          window.location.assign("/login");
          return;
        }
        if (!resp.ok) {
          const data = await resp.json().catch(function () { return {}; });
          throw new Error((data && data.message) ? data.message : ("HTTP " + resp.status));
        }
        const blob = await resp.blob();
        if (!ctx.isCurrent()) return;
        if (localBlobURL) URL.revokeObjectURL(localBlobURL);
        localBlobURL = URL.createObjectURL(blob);
        img.src = localBlobURL;
        const w = resp.headers.get("X-Fleet-Frame-Width") || "?";
        const h = resp.headers.get("X-Fleet-Frame-Height") || "?";
        const surf = resp.headers.get("X-Fleet-Frame-Surface") || "display";
        meta.textContent = "Captured " + w + "x" + h + " (" + surf + ") · " + formatBytes(blob.size);
        previewBox.hidden = false;
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        errBox.textContent = err ? err.message : "Frame capture failed.";
        errBox.hidden = false;
      } finally {
        if (ctx.isCurrent()) capBtn.disabled = false;
      }
    });

    els.modalBody.append(form, previewBox);
    reasonInput.focus();
  }

  // --- Phase 2B: On-Demand Live View & Fenced Human Takeover Modal (H2, H8, M1, M9) ---

  function openLiveModal(ws, sl) {
    const ctx = openModal("On-Demand Live View & Takeover", sl.capability_type + " · " + sl.slot_ref);
    let localWS = null;
    let localSess = null;
    let localRFB = null;

    registerModalDisposer(function () {
      if (localRFB) {
        try { localRFB.destroy(); } catch (_ignored) {}
        localRFB = null;
      }
      if (localWS) {
        try { localWS.close(); } catch (_ignored) {}
        localWS = null;
      }
      if (localSess) {
        const sid = localSess.session_id;
        localSess = null;
        apiMutate("DELETE", "/api/v1/live-sessions/" + encodeURIComponent(sid)).catch(function () {});
      }
    });

    const notice = document.createElement("div");
    notice.className = "alert alert-warn";
    notice.textContent = "Opening a live session attaches an active stream and pauses idle-slot reclamation until closed. Starts read-only (view) by default.";
    els.modalBody.appendChild(notice);

    const form = document.createElement("form");
    form.className = "modal-form";

    const supported = (caps.live && Array.isArray(caps.live.supported_protocols)) ? caps.live.supported_protocols : [];
    const protoLabel = document.createElement("label");
    protoLabel.className = "modal-field";
    const protoText = document.createElement("span");
    protoText.textContent = "Protocol Profile";
    const protoSel = document.createElement("select");
    protoSel.className = "control";
    const optAuto = document.createElement("option");
    optAuto.value = "auto";
    optAuto.textContent = "Auto-detect slot protocol";
    protoSel.appendChild(optAuto);
    if (supported.indexOf("product-terminal.v1") !== -1) {
      const optTerm = document.createElement("option");
      optTerm.value = "product-terminal.v1";
      optTerm.textContent = "Interactive PTY Terminal (product-terminal.v1)";
      protoSel.appendChild(optTerm);
    }
    if (supported.indexOf("product-rfb.v1") !== -1) {
      const optRFB = document.createElement("option");
      optRFB.value = "product-rfb.v1";
      optRFB.textContent = "Desktop RFB Stream (product-rfb.v1)";
      protoSel.appendChild(optRFB);
    }
    protoLabel.append(protoText, protoSel);
    form.appendChild(protoLabel);

    let modeSel = null;
    if (caps.live && caps.live.takeover_authorized) {
      const modeLabel = document.createElement("label");
      modeLabel.className = "modal-field";
      const modeText = document.createElement("span");
      modeText.textContent = "Initial Access Mode (Terminal requires control at open; RFB supports dynamic switch)";
      modeSel = document.createElement("select");
      modeSel.className = "control";
      const optView = document.createElement("option");
      optView.value = "view";
      optView.textContent = "View-only (read-only observation)";
      const optCtrl = document.createElement("option");
      optCtrl.value = "control";
      optCtrl.textContent = "Control (fenced human takeover)";
      modeSel.append(optView, optCtrl);
      modeLabel.append(modeText, modeSel);
      form.appendChild(modeLabel);
    }

    const reasonInput = appendTextField(form, "Audit Reason (8..256 chars; never enter secrets)", "e.g. Live troubleshooting of interactive session", true);
    reasonInput.minLength = 8;
    reasonInput.maxLength = 256;
    let ticketInput = null;
    if (caps.live && caps.live.require_breakglass_ticket) {
      ticketInput = appendTextField(form, "Break-Glass Ticket ID", "e.g. INC-2026-1042", true);
    }

    const errBox = document.createElement("div");
    errBox.className = "alert alert-destructive";
    errBox.hidden = true;
    form.appendChild(errBox);

    const liveStage = document.createElement("div");
    liveStage.hidden = true;
    const statusRow = document.createElement("div");
    statusRow.className = "sheet-actions";
    const modeBadgeWrap = document.createElement("span");
    const takeoverBtn = document.createElement("button");
    takeoverBtn.type = "button";
    takeoverBtn.className = "btn btn-amber btn-sm";
    takeoverBtn.textContent = "Take Control (Takeover)";
    takeoverBtn.hidden = true;
    const resyncBtn = document.createElement("button");
    resyncBtn.type = "button";
    resyncBtn.className = "btn btn-sm";
    resyncBtn.textContent = "Resync Display";
    resyncBtn.hidden = true;
    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "btn btn-destructive btn-sm";
    revokeBtn.textContent = "Disconnect & Revoke";
    statusRow.append(modeBadgeWrap, takeoverBtn, resyncBtn, revokeBtn);

    const rfbStage = document.createElement("div");
    rfbStage.className = "rfb-stage";
    rfbStage.hidden = true;
    const rfbCanvas = document.createElement("canvas");
    rfbCanvas.className = "rfb-canvas";
    rfbCanvas.tabIndex = 0;
    rfbCanvas.setAttribute("aria-label", "Live RFB desktop framebuffer");
    const rfbCaption = document.createElement("div");
    rfbCaption.className = "rfb-caption";
    const rfbStatusText = document.createElement("span");
    rfbStatusText.textContent = "Awaiting RFB 3.8 handshake...";
    const rfbHintText = document.createElement("span");
    rfbHintText.textContent = "Read-only view";
    rfbCaption.append(rfbStatusText, rfbHintText);
    rfbStage.append(rfbCanvas, rfbCaption);

    const termOut = document.createElement("pre");
    termOut.className = "terminal-box";
    const termRow = document.createElement("div");
    termRow.className = "terminal-input-row";
    const termInput = document.createElement("input");
    termInput.className = "control";
    termInput.type = "text";
    termInput.placeholder = "Type command to send to live PTY (binary stdin; requires control mode)";
    const termSendBtn = document.createElement("button");
    termSendBtn.type = "button";
    termSendBtn.className = "btn btn-primary";
    termSendBtn.textContent = "Send";
    termRow.append(termInput, termSendBtn);
    liveStage.append(statusRow, rfbStage, termOut, termRow);

    const footer = document.createElement("div");
    footer.className = "modal-footer";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn";
    closeBtn.textContent = "Close";
    closeBtn.addEventListener("click", closeModal);
    const openBtn = document.createElement("button");
    openBtn.type = "submit";
    openBtn.className = "btn btn-primary";
    openBtn.textContent = "Open Live Session";
    footer.append(closeBtn, openBtn);
    form.appendChild(footer);

    const utf8Enc = new TextEncoder();
    const utf8Dec = new TextDecoder();

    function syncLiveModeUI(sess) {
      clearNode(modeBadgeWrap);
      const isCtrl = sess.access_mode === "control";
      const label = isCtrl ? ("mode: control (fence #" + (sess.control_fence || 0) + ")") : "mode: view-only";
      modeBadgeWrap.appendChild(makeBadge(label, isCtrl ? "warn" : "ok"));
      // H8: Only show dynamic /mode toggle when protocol supports it (product-rfb.v1).
      takeoverBtn.hidden = !(sess.supports_dynamic_mode && caps.live && caps.live.takeover_authorized);
      takeoverBtn.textContent = isCtrl ? "Release to View-Only" : "Take Control (Takeover)";
      const isTerm = sess.protocol_profile === "product-terminal.v1";
      const isRFB = sess.protocol_profile === "product-rfb.v1";
      resyncBtn.hidden = !isRFB;
      rfbStage.hidden = !isRFB;
      termOut.hidden = isRFB;
      termRow.hidden = !isTerm;
      termInput.disabled = !isCtrl;
      termSendBtn.disabled = !isCtrl;
      if (localRFB) {
        localRFB.setControl(isCtrl);
      }
      if (isRFB) {
        rfbHintText.textContent = isCtrl
          ? "Control active · click canvas for input · Ctrl+Alt+Esc releases focus"
          : "View-only · input blocked server-side";
      }
    }

    resyncBtn.addEventListener("click", function () {
      if (localRFB) localRFB.requestFullRefresh();
    });

    function sendTermLine() {
      if (!localWS || localWS.readyState !== 1 || !localSess || localSess.access_mode !== "control") return;
      // H8: product-terminal.v1 consumes raw PTY stdin over BINARY WebSocket frames.
      const bytes = utf8Enc.encode(termInput.value + "\n");
      termInput.value = "";
      localWS.send(bytes);
    }

    termSendBtn.addEventListener("click", sendTermLine);
    termInput.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") {
        ev.preventDefault();
        sendTermLine();
      }
    });

    takeoverBtn.addEventListener("click", async function () {
      if (!localSess) return;
      errBox.hidden = true;
      const targetMode = localSess.access_mode === "control" ? "view" : "control";
      takeoverBtn.disabled = true;
      try {
        const body = {
          access_mode: targetMode,
          reason: reasonInput.value.trim() || "Operator mode switch"
        };
        // M-08: Only send a fresh single-use break-glass ticket when elevating
        // to control; downgrading back to view must never replay a consumed ticket.
        if (targetMode === "control" && ticketInput && ticketInput.value.trim()) {
          body.ticket_id = ticketInput.value.trim();
        }
        const res = await apiMutate("POST", "/api/v1/live-sessions/" + encodeURIComponent(localSess.session_id) + "/mode", body, ctx.signal);
        if (!res || !ctx.isCurrent()) return;
        if (targetMode === "control" && ticketInput) {
          ticketInput.value = "";
        }
        localSess.access_mode = res.access_mode;
        localSess.control_fence = res.control_fence;
        syncLiveModeUI(localSess);
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        errBox.textContent = err ? err.message : "Mode switch failed.";
        errBox.hidden = false;
      } finally {
        if (ctx.isCurrent()) takeoverBtn.disabled = false;
      }
    });

    revokeBtn.addEventListener("click", async function () {
      if (!localSess) {
        closeModal();
        return;
      }
      errBox.hidden = true;
      revokeBtn.disabled = true;
      const sid = localSess.session_id;
      try {
        if (localRFB) {
          try { localRFB.destroy(); } catch (_ignored) {}
          localRFB = null;
        }
        if (localWS) {
          try { localWS.close(); } catch (_ignored) {}
          localWS = null;
        }
        await apiMutate("DELETE", "/api/v1/live-sessions/" + encodeURIComponent(sid), undefined, ctx.signal);
        localSess = null;
        if (!ctx.isCurrent()) return;
        closeModal();
        showSuccess("Live session " + sid + " revoked.");
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        errBox.textContent = "Failed to revoke live session: " + (err ? err.message : "unknown error");
        errBox.hidden = false;
      } finally {
        if (ctx.isCurrent()) revokeBtn.disabled = false;
      }
    });

    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      errBox.hidden = true;
      openBtn.disabled = true;
      try {
        const payload = {
          protocol_profile: protoSel.value,
          access_mode: modeSel ? modeSel.value : "view",
          expected_workspace_generation: ws.workspace_generation,
          expected_slot_generation: sl.slot_generation,
          reason: reasonInput.value.trim()
        };
        if (ticketInput) {
          payload.ticket_id = ticketInput.value.trim();
          ticketInput.value = "";
        }
        // M6: Do NOT abort issuance on modal close so if the server commits the
        // live session we still receive session_id and immediately issue DELETE!
        const sess = await apiMutate("POST", "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/live-sessions", payload);
        if (!sess) return;
        if (!ctx.isCurrent()) {
          apiMutate("DELETE", "/api/v1/live-sessions/" + encodeURIComponent(sess.session_id)).catch(function () {});
          return;
        }
        localSess = sess;
        // M-08: Clear consumed single-use Break-Glass ticket immediately after connect.
        if (ticketInput) {
          ticketInput.value = "";
        }
        syncLiveModeUI(sess);
        liveStage.hidden = false;
        termOut.textContent = "[session " + sess.session_id + " · protocol " + sess.protocol_profile + "]\nConnecting same-origin live WebSocket...\n";

        const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
        const wsURL = wsProto + "//" + window.location.host + sess.websocket_path;
        // H2 / H8: Send protocol + single-use Fleet subprotocol (raw Local Live ticket stays server-side).
        const wsConn = new WebSocket(wsURL, [sess.protocol_profile, sess.connect_subprotocol]);
        wsConn.binaryType = "arraybuffer";
        localWS = wsConn;
        if (sess.protocol_profile === "product-rfb.v1" && window.FleetRFB) {
          rfbStatusText.textContent = "Connecting same-origin RFB 3.8 stream...";
          localRFB = window.FleetRFB.createClient({
            ws: wsConn,
            canvas: rfbCanvas,
            controlEnabled: sess.access_mode === "control",
            onStatus: function (msg) {
              if (ctx.isCurrent()) rfbStatusText.textContent = msg;
            },
            onReady: function (info) {
              if (!ctx.isCurrent()) return;
              rfbStatusText.textContent = "RFB live · " + info.width + "x" + info.height;
              if (localSess && localSess.access_mode === "control") {
                rfbCanvas.focus();
              }
            },
            onError: function (msg) {
              if (!ctx.isCurrent()) return;
              errBox.textContent = msg || "RFB stream protocol error.";
              errBox.hidden = false;
            }
          });
        }
        wsConn.addEventListener("open", function () {
          if (!ctx.isCurrent()) {
            wsConn.close();
            return;
          }
          if (sess.protocol_profile === "product-rfb.v1") {
            rfbStatusText.textContent = "WebSocket open · performing RFB 3.8 handshake...";
          } else {
            termOut.textContent += "[connected: " + sess.protocol_profile + "]\n";
          }
        });
        wsConn.addEventListener("message", function (msgEv) {
          if (!ctx.isCurrent()) return;
          if (sess.protocol_profile === "product-rfb.v1" && localRFB && msgEv.data instanceof ArrayBuffer) {
            localRFB.handleBinaryMessage(msgEv.data);
            return;
          }
          if (typeof msgEv.data === "string") {
            termOut.textContent += msgEv.data;
          } else if (msgEv.data instanceof ArrayBuffer) {
            if (sess.protocol_profile === "product-terminal.v1") {
              termOut.textContent += utf8Dec.decode(msgEv.data, { stream: true });
            } else {
              termOut.textContent += "[binary stream frame " + msgEv.data.byteLength + " B]\n";
            }
          }
          if (termOut.textContent.length > 32768) {
            termOut.textContent = termOut.textContent.slice(-24576);
          }
          termOut.scrollTop = termOut.scrollHeight;
        });
        wsConn.addEventListener("close", function (clEv) {
          if (!ctx.isCurrent()) return;
          if (localRFB) {
            rfbStatusText.textContent = "RFB disconnected (code=" + clEv.code + ")";
            localRFB.destroy();
            localRFB = null;
          } else {
            termOut.textContent += "\n[stream closed code=" + clEv.code + "]\n";
          }
        });
        wsConn.addEventListener("error", function () {
          if (!ctx.isCurrent()) return;
          if (localRFB) {
            rfbStatusText.textContent = "RFB transport error";
          } else {
            termOut.textContent += "\n[stream transport error]\n";
          }
        });
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        errBox.textContent = err ? err.message : "Failed to open live session.";
        errBox.hidden = false;
        openBtn.disabled = false;
      }
    });

    els.modalBody.append(form, liveStage);
    reasonInput.focus();
  }

  // --- Phase 2B: Seekable WebM Recording & Audited Playback Modal (H4, M10, L5) ---

  function openRecordingsModal(ws, sl) {
    const ctx = openModal("Recording & Seekable WebM Playback", sl.capability_type + " · " + sl.slot_ref);
    let pollFinalizeTimer = null;

    const errBox = document.createElement("div");
    errBox.className = "alert alert-destructive";
    errBox.hidden = true;
    els.modalBody.appendChild(errBox);

    // Shared audited reason / Break-Glass ticket form used by Play, Start, and Finalize (H4, M10).
    const authForm = document.createElement("form");
    authForm.className = "modal-form";
    const reasonInput = appendTextField(authForm, "Audit Reason (8..256 chars; required for playback, start, or finalize)", "e.g. Post-incident session playback review", true);
    reasonInput.minLength = 8;
    reasonInput.maxLength = 256;
    let ticketInput = null;
    if (caps.playback && caps.playback.require_breakglass_ticket) {
      ticketInput = appendTextField(authForm, "Break-Glass Ticket ID", "e.g. INC-2026-1042", true);
    }
    if (caps.playback && caps.playback.control_authorized) {
      const startBtn = document.createElement("button");
      startBtn.type = "submit";
      startBtn.className = "btn btn-primary btn-sm";
      startBtn.textContent = "Start Bypass Recording";
      authForm.appendChild(startBtn);
      authForm.addEventListener("submit", async function (ev) {
        ev.preventDefault();
        errBox.hidden = true;
        startBtn.disabled = true;
        try {
          const payload = {
            expected_workspace_generation: ws.workspace_generation,
            expected_slot_generation: sl.slot_generation,
            reason: reasonInput.value.trim()
          };
          if (ticketInput) {
            payload.ticket_id = ticketInput.value.trim();
            ticketInput.value = "";
          }
          await apiMutate("POST", "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/recordings/start", payload, ctx.signal);
          if (ctx.isCurrent()) await loadList();
        } catch (err) {
          if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
          errBox.textContent = err ? err.message : "Failed to start recording.";
          errBox.hidden = false;
        } finally {
          if (ctx.isCurrent()) startBtn.disabled = false;
        }
      });
    } else {
      authForm.addEventListener("submit", function (ev) { ev.preventDefault(); });
    }
    els.modalBody.appendChild(authForm);

    const videoWrap = document.createElement("div");
    videoWrap.hidden = true;
    const video = document.createElement("video");
    video.className = "video-player";
    video.controls = true;
    video.preload = "metadata";
    video.addEventListener("error", function () {
      if (!ctx.isCurrent() || videoWrap.hidden) return;
      errBox.textContent = "Video stream stopped or playback grant expired. Re-authorize playback to continue.";
      errBox.hidden = false;
    });
    const videoMeta = document.createElement("p");
    videoMeta.className = "muted";
    videoWrap.append(video, videoMeta);
    els.modalBody.appendChild(videoWrap);

    registerModalDisposer(function () {
      if (pollFinalizeTimer !== null) {
        clearTimeout(pollFinalizeTimer);
        pollFinalizeTimer = null;
      }
      try {
        video.pause();
        video.removeAttribute("src");
        video.load();
      } catch (_ignored) {}
    });

    const listWrap = document.createElement("div");
    els.modalBody.appendChild(listWrap);
    let playSeq = 0;

    function scheduleFinalizePoll(remaining) {
      if (pollFinalizeTimer !== null) clearTimeout(pollFinalizeTimer);
      if (remaining <= 0 || !ctx.isCurrent()) return;
      pollFinalizeTimer = setTimeout(async function () {
        if (!ctx.isCurrent()) return;
        const stillFinalizing = await loadList();
        if (stillFinalizing && ctx.isCurrent()) {
          scheduleFinalizePoll(remaining - 1);
        }
      }, 1000);
    }

    async function loadList() {
      clearNode(listWrap);
      const loading = document.createElement("p");
      loading.className = "muted";
      loading.textContent = "Loading sanitized slot recordings...";
      listWrap.appendChild(loading);
      try {
        const data = await apiGet("/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/recordings", ctx.signal);
        if (!data || !ctx.isCurrent()) return false;
        clearNode(listWrap);
        if (!data.items || data.items.length === 0) {
          const empty = document.createElement("p");
          empty.className = "muted";
          empty.textContent = "No recordings found for this slot.";
          listWrap.appendChild(empty);
          return false;
        }
        let hasFinalizing = false;
        data.items.forEach(function (rec) {
          if (rec.state === "finalizing") hasFinalizing = true;
          const row = document.createElement("div");
          row.className = "rec-row";

          const meta = document.createElement("div");
          meta.className = "rec-meta";
          const top = document.createElement("div");
          top.className = "slot-card-title";
          const code = document.createElement("span");
          code.className = "ref-code";
          code.textContent = rec.recording_ref;
          top.append(code, makeBadge(rec.state, rec.playable ? "ok" : (rec.state === "failed" ? "bad" : "warn")));
          const sub = document.createElement("span");
          sub.className = "muted";
          sub.textContent = formatDurationMS(rec.duration_ms) + " · " + formatBytes(rec.bytes_total) + " · " + (rec.width || 0) + "x" + (rec.height || 0) + "@" + (rec.fps || 0) + "fps";
          meta.append(top, sub);

          const actions = document.createElement("div");
          actions.className = "filter-actions";
          if (rec.playable) {
            const playBtn = document.createElement("button");
            playBtn.type = "button";
            playBtn.className = "btn btn-primary btn-sm";
            playBtn.textContent = "Authorize & Play";
            playBtn.addEventListener("click", async function () {
              errBox.hidden = true;
              const reasonVal = reasonInput.value.trim();
              if (reasonVal.length < 8) {
                errBox.textContent = "Enter an audit reason (8..256 chars) above before authorizing playback.";
                errBox.hidden = false;
                reasonInput.focus();
                return;
              }
              playBtn.disabled = true;
              const reqSeq = ++playSeq;
              try {
                // H4: Mint session-bound audited playback grant before GET/Range video streaming.
                const payload = { reason: reasonVal };
                if (ticketInput) {
                  payload.ticket_id = ticketInput.value.trim();
                  ticketInput.value = "";
                }
                const grant = await apiMutate("POST", "/api/v1/recordings/" + encodeURIComponent(rec.recording_ref) + "/playback-grants", payload, ctx.signal);
                if (!grant || !ctx.isCurrent() || reqSeq !== playSeq) return;
                video.src = grant.video_path;
                videoMeta.textContent = "Playing " + rec.recording_ref + " (HTTP 206 Range Seekable VP8 WebM · grant expires " + formatShortTime(grant.expires_at) + ")";
                videoWrap.hidden = false;
                video.play().catch(function () {});
              } catch (err) {
                if (!ctx.isCurrent() || reqSeq !== playSeq || (err && err.name === "AbortError")) return;
                errBox.textContent = err ? err.message : "Playback authorization failed.";
                errBox.hidden = false;
              } finally {
                if (ctx.isCurrent()) playBtn.disabled = false;
              }
            });
            actions.appendChild(playBtn);
          } else if (caps.playback && caps.playback.control_authorized && (rec.state === "recording" || rec.state === "starting")) {
            const finBtn = document.createElement("button");
            finBtn.type = "button";
            finBtn.className = "btn btn-amber btn-sm";
            finBtn.textContent = "Finalize";
            finBtn.addEventListener("click", async function () {
              errBox.hidden = true;
              const reasonVal = reasonInput.value.trim();
              if (reasonVal.length < 8) {
                errBox.textContent = "Enter an audit reason (8..256 chars) above before finalizing.";
                errBox.hidden = false;
                reasonInput.focus();
                return;
              }
              finBtn.disabled = true;
              try {
                const payload = { reason: reasonVal };
                if (ticketInput) {
                  payload.ticket_id = ticketInput.value.trim();
                  ticketInput.value = "";
                }
                const res = await apiMutate("POST", "/api/v1/recordings/" + encodeURIComponent(rec.recording_ref) + "/finalize", payload, ctx.signal);
                if (!res || !ctx.isCurrent()) return;
                await loadList();
                if (res.accepted_async) {
                  scheduleFinalizePoll(15);
                }
              } catch (err) {
                if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
                errBox.textContent = err ? err.message : "Failed to finalize recording.";
                errBox.hidden = false;
              } finally {
                if (ctx.isCurrent()) finBtn.disabled = false;
              }
            });
            actions.appendChild(finBtn);
          }
          row.append(meta, actions);
          listWrap.appendChild(row);
        });
        return hasFinalizing;
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return false;
        clearNode(listWrap);
        errBox.textContent = err ? err.message : "Unable to load recordings.";
        errBox.hidden = false;
        return false;
      }
    }

    loadList();
  }

  async function fetchAndRenderDetail(ref, showLoading) {
    abortPendingDetail();
    const reqSeq = ++detailReqSeq;
    const controller = (typeof AbortController !== "undefined") ? new AbortController() : null;
    detailAbort = controller;

    if (showLoading) {
      clearNode(els.drawerBody);
      const loading = document.createElement("p");
      loading.className = "muted";
      loading.textContent = "Loading sanitized workspace metadata...";
      els.drawerBody.appendChild(loading);
    }

    try {
      const data = await apiGet("/api/v1/workspaces/" + encodeURIComponent(ref), controller ? controller.signal : undefined);
      if (!data) return;
      if (reqSeq !== detailReqSeq || ref !== selectedRef || els.drawer.hidden) {
        return;
      }
      renderDetail(data.workspace);
    } catch (err) {
      if (err && err.name === "AbortError") {
        return;
      }
      if (reqSeq !== detailReqSeq || ref !== selectedRef || els.drawer.hidden) {
        return;
      }
      clearNode(els.drawerBody);
      const p = document.createElement("p");
      if (err && err.status === 404) {
        p.className = "muted";
        p.textContent = "Workspace is no longer present in the current projection.";
      } else {
        p.className = "error-text";
        p.textContent = "Workspace detail is temporarily unavailable (" + (err ? err.message : "unknown error") + ").";
      }
      els.drawerBody.appendChild(p);
    }
  }

  function openDetail(ref) {
    selectedRef = ref;
    els.drawer.hidden = false;
    if (els.backdrop) els.backdrop.hidden = false;
    els.drawerTitle.textContent = ref;
    highlightSelectedRow();
    fetchAndRenderDetail(ref, true);
  }

  function renderDetail(ws) {
    clearNode(els.drawerBody);

    const badges = document.createElement("div");
    badges.className = "sheet-badges";
    badges.appendChild(makeBadge(ws.state, stateVariant(ws.state, ws.anomaly)));
    badges.appendChild(makeBadge(ws.health_status, healthVariant(ws.health_status)));
    badges.appendChild(makeBadge("isolation: " + ws.isolation_profile, "muted"));
    if (ws.quarantined) {
      badges.appendChild(makeBadge("quarantined", "bad"));
    }
    els.drawerBody.appendChild(badges);

    if (caps.ops && caps.ops.available) {
      const wsActions = document.createElement("div");
      wsActions.className = "sheet-actions";

      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-amber btn-sm";
      revBtn.textContent = "Revoke Access";
      revBtn.addEventListener("click", function () {
        openOpsModal({
          title: "Revoke All Workspace Access",
          warning: "Immediately closes all active Web Gateway, Live, and Recording streams for " + ws.resource_ref + " (generation g" + ws.workspace_generation + ").",
          path: "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/actions/revoke-access",
          payload: { expected_workspace_generation: ws.workspace_generation },
          submitLabel: "Revoke Workspace Access"
        });
      });

      const destBtn = document.createElement("button");
      destBtn.type = "button";
      destBtn.className = "btn btn-destructive btn-sm";
      destBtn.textContent = "Destroy Workspace";
      destBtn.addEventListener("click", function () {
        openOpsModal({
          title: "Destroy Workspace",
          warning: "Irreversibly terminates all slots and destroys " + ws.resource_ref + " fenced at generation g" + ws.workspace_generation + ".",
          path: "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/actions/destroy",
          payload: { expected_workspace_generation: ws.workspace_generation },
          requireConfirmRef: ws.resource_ref,
          destructive: true,
          closeDetailOnSuccess: true,
          submitLabel: "Destroy Workspace"
        });
      });

      wsActions.append(revBtn, destBtn);
      els.drawerBody.appendChild(wsActions);
    }

    const dl = document.createElement("dl");
    dl.className = "kv-list";
    addKVRow(dl, "Tenant Alias", ws.tenant_alias);
    addKVRow(dl, "Generation / Rev", "g" + ws.workspace_generation + " / r" + ws.revision);
    addKVRow(dl, "Egress Policy", ws.egress_policy_alias);
    addKVRow(dl, "Memory Limit", formatBytes(ws.total_memory_limit_bytes));
    addKVRow(dl, "Anomaly", ws.anomaly ? "true" : "false");
    addKVRow(dl, "Quarantined", ws.quarantined ? "true" : "false");
    addKVRow(dl, "Created At", ws.created_at || "-");
    addKVRow(dl, "Updated At", ws.updated_at || "-");
    els.drawerBody.appendChild(dl);

    const slotCount = ws.slots ? ws.slots.length : 0;
    const h3 = document.createElement("div");
    h3.className = "detail-section-title";
    const h3Label = document.createElement("span");
    h3Label.textContent = "Capability Slots";
    const h3Count = document.createElement("span");
    h3Count.className = "pill pill-mono";
    h3Count.textContent = String(slotCount);
    h3.append(h3Label, h3Count);
    els.drawerBody.appendChild(h3);

    if (!ws.slots || ws.slots.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No capability slots attached.";
      els.drawerBody.appendChild(p);
      return;
    }

    ws.slots.forEach(function (sl) {
      const card = document.createElement("div");
      card.className = "slot-card";

      const head = document.createElement("div");
      head.className = "slot-card-head";

      const left = document.createElement("div");
      left.className = "slot-card-title";
      const capChip = document.createElement("span");
      capChip.className = "cap-chip";
      capChip.textContent = sl.capability_type;
      const genTag = document.createElement("span");
      genTag.className = "mono-text";
      genTag.textContent = "g" + sl.slot_generation;
      left.append(capChip, genTag);

      head.append(left, makeBadge(sl.state, stateVariant(sl.state, sl.state === "failed" || sl.state === "outcome_unknown")));
      card.appendChild(head);

      const refLine = document.createElement("div");
      refLine.className = "slot-ref-line";
      refLine.textContent = sl.slot_ref;
      card.appendChild(refLine);

      const grid = document.createElement("div");
      grid.className = "slot-kv";
      addSlotAttr(grid, "Access Mode", sl.access_mode);
      addSlotAttr(grid, "Idle Duration", formatIdle(sl.idle_seconds));
      addSlotAttr(grid, "Memory Limit", formatBytes(sl.memory_limit_bytes));
      addSlotAttr(grid, "Egress Policy", sl.egress_policy_alias);
      addSlotAttr(grid, "Warm / Pin / Stream", (sl.warm_hit ? "warm" : "cold") + " · " + (sl.pinned ? "pinned" : "unpinned") + " · " + (sl.active_stream ? "live" : "idle"));
      addSlotAttr(grid, "Error Category", sl.error_category);
      card.appendChild(grid);

      const slotActions = document.createElement("div");
      slotActions.className = "slot-actions";

      if (caps.frame_preview && caps.frame_preview.available) {
        const frameBtn = document.createElement("button");
        frameBtn.type = "button";
        frameBtn.className = "btn btn-sm";
        frameBtn.textContent = "Frame Preview";
        frameBtn.addEventListener("click", function () { openFramePreviewModal(ws, sl); });
        slotActions.appendChild(frameBtn);
      }
      if (caps.live && caps.live.available) {
        const liveBtn = document.createElement("button");
        liveBtn.type = "button";
        liveBtn.className = "btn btn-emerald btn-sm";
        liveBtn.textContent = caps.live.takeover_authorized ? "Live / Takeover" : "Live View";
        liveBtn.addEventListener("click", function () { openLiveModal(ws, sl); });
        slotActions.appendChild(liveBtn);
      }
      if (caps.playback && caps.playback.available) {
        const recBtn = document.createElement("button");
        recBtn.type = "button";
        recBtn.className = "btn btn-sm";
        recBtn.textContent = "Recordings";
        recBtn.addEventListener("click", function () { openRecordingsModal(ws, sl); });
        slotActions.appendChild(recBtn);
      }
      if (caps.ops && caps.ops.available) {
        const revSlotBtn = document.createElement("button");
        revSlotBtn.type = "button";
        revSlotBtn.className = "btn btn-amber btn-sm";
        revSlotBtn.textContent = "Revoke";
        revSlotBtn.addEventListener("click", function () {
          openOpsModal({
            title: "Revoke Slot Access (" + sl.capability_type + ")",
            warning: "Immediately revokes active grants and streams for " + sl.slot_ref + " (ws g" + ws.workspace_generation + " / slot g" + sl.slot_generation + ").",
            path: "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/actions/revoke-access",
            payload: { expected_workspace_generation: ws.workspace_generation, expected_slot_generation: sl.slot_generation },
            submitLabel: "Revoke Slot Access"
          });
        });

        const detSlotBtn = document.createElement("button");
        detSlotBtn.type = "button";
        detSlotBtn.className = "btn btn-destructive btn-sm";
        detSlotBtn.textContent = "Detach";
        detSlotBtn.addEventListener("click", function () {
          openOpsModal({
            title: "Detach Capability Slot (" + sl.capability_type + ")",
            warning: "Revokes streams and detaches " + sl.slot_ref + " fenced at ws g" + ws.workspace_generation + " / slot g" + sl.slot_generation + ".",
            path: "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/actions/detach",
            payload: { expected_workspace_generation: ws.workspace_generation, expected_slot_generation: sl.slot_generation },
            destructive: true,
            submitLabel: "Detach Slot"
          });
        });
        slotActions.append(revSlotBtn, detSlotBtn);
      }
      if (slotActions.childNodes.length > 0) {
        card.appendChild(slotActions);
      }

      els.drawerBody.appendChild(card);
    });
  }

  async function refreshAll() {
    if (loggingOut) return;
    if (!sessionReady) {
      try {
        const ok = await initSession();
        if (!ok) return;
      } catch (err) {
        showError("Unable to initialize Fleet Console session (" + (err ? err.message : "unknown error") + ").");
        return;
      }
    }
    if (refreshInFlight) {
      pendingRefresh = true;
      return;
    }
    refreshInFlight = true;
    const reqSeq = ++listReqSeq;
    clearError();
    try {
      const [overview, list] = await Promise.all([
        apiGet("/api/v1/overview"),
        apiGet(buildWorkspaceListURL())
      ]);
      if (loggingOut || !overview || !list || reqSeq !== listReqSeq) return;
      renderOverview(overview);
      renderWorkspaceList(list);
      if (selectedRef && !els.drawer.hidden) {
        fetchAndRenderDetail(selectedRef, false);
      }
      if (activeTab === "operations") {
        refreshOperations();
      }
    } catch (err) {
      if (!loggingOut && reqSeq === listReqSeq) {
        showError("Unable to refresh Fleet projection (" + (err ? err.message : "unknown error") + ").");
      }
    } finally {
      refreshInFlight = false;
      if (pendingRefresh && !loggingOut) {
        pendingRefresh = false;
        refreshAll();
      }
    }
  }

  async function initSession() {
    const data = await apiGet("/auth/session");
    if (!data) return false;
    csrfToken = data.csrf_token || "";
    sessionReady = true;
    if (data.principal && data.principal.subject) {
      els.subject.textContent = data.principal.subject;
      els.subject.hidden = false;
    }
    if (data.capabilities) {
      caps = data.capabilities;
    }
    syncCapabilitiesUI();
    return true;
  }

  function clearCursorsAndDisablePagination() {
    currentCursor = "";
    nextCursor = "";
    els.firstPageBtn.disabled = true;
    els.nextPageBtn.disabled = true;
  }

  if (els.themeToggleBtn) {
    els.themeToggleBtn.addEventListener("click", function () {
      const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
    });
  }

  if (els.tabWorkspaces) {
    els.tabWorkspaces.addEventListener("click", function () { switchTab("workspaces"); });
  }
  if (els.tabOperations) {
    els.tabOperations.addEventListener("click", function () { switchTab("operations"); });
  }

  els.refreshBtn.addEventListener("click", function () {
    clearSuccess();
    refreshAll();
  });

  els.togglePollBtn.addEventListener("click", function () {
    pollEnabled = !pollEnabled;
    syncPollUI();
    if (pollEnabled) {
      schedulePoll();
    } else {
      stopPolling();
    }
  });

  els.logoutBtn.addEventListener("click", async function () {
    const prevPollEnabled = pollEnabled;
    loggingOut = true;
    pollEnabled = false;
    syncPollUI();
    stopPolling();
    abortPendingDetail();
    closeModal();
    els.logoutBtn.disabled = true;
    clearError();
    try {
      const resp = await fetch("/auth/session", {
        method: "DELETE",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": csrfToken }
      });
      if (resp.status === 204 || resp.status === 401) {
        csrfToken = "";
        sessionReady = false;
        window.location.assign("/login");
        return;
      }
      if (resp.status === 403) {
        try {
          await initSession();
        } catch (_ignored) {}
      }
      loggingOut = false;
      pollEnabled = prevPollEnabled;
      syncPollUI();
      els.logoutBtn.disabled = false;
      showError("Sign-out failed (HTTP " + resp.status + "). Your session may still be active; retry Sign out.");
      if (pollEnabled) schedulePoll();
    } catch (_err) {
      loggingOut = false;
      pollEnabled = prevPollEnabled;
      syncPollUI();
      els.logoutBtn.disabled = false;
      showError("Sign-out request failed due to a network error. Your session may still be active; retry Sign out.");
      if (pollEnabled) schedulePoll();
    }
  });

  els.filterForm.addEventListener("submit", function (ev) {
    ev.preventDefault();
    appliedFilters = {
      state: els.filterState.value,
      isolation: els.filterIso.value,
      capability: els.filterCap.value.trim().toLowerCase(),
      quarantined: els.filterQuar.value,
      anomaly: els.filterAnom.value
    };
    clearCursorsAndDisablePagination();
    listReqSeq++;
    refreshAll();
  });

  els.resetBtn.addEventListener("click", function () {
    els.filterState.value = "";
    els.filterIso.value = "";
    els.filterCap.value = "";
    els.filterQuar.value = "";
    els.filterAnom.value = "";
    appliedFilters = { state: "", isolation: "", capability: "", quarantined: "", anomaly: "" };
    clearCursorsAndDisablePagination();
    listReqSeq++;
    refreshAll();
  });

  els.firstPageBtn.addEventListener("click", function () {
    clearCursorsAndDisablePagination();
    listReqSeq++;
    refreshAll();
  });

  els.nextPageBtn.addEventListener("click", function () {
    if (nextCursor) {
      currentCursor = nextCursor;
      nextCursor = "";
      els.nextPageBtn.disabled = true;
      listReqSeq++;
      refreshAll();
    }
  });

  els.closeDrawerBtn.addEventListener("click", closeDetail);
  if (els.backdrop) {
    els.backdrop.addEventListener("click", closeDetail);
  }
  if (els.closeModalBtn) {
    els.closeModalBtn.addEventListener("click", closeModal);
  }
  if (els.modalBackdrop) {
    els.modalBackdrop.addEventListener("click", closeModal);
  }

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      if (!els.modal.hidden) {
        closeModal();
      } else if (!els.drawer.hidden) {
        closeDetail();
      }
    }
  });

  document.addEventListener("visibilitychange", function () {
    if (document.hidden) {
      stopPolling();
    } else if (pollEnabled && !loggingOut) {
      refreshAll().then(schedulePoll);
    }
  });

  window.addEventListener("offline", stopPolling);
  window.addEventListener("online", function () {
    if (pollEnabled && !loggingOut && !document.hidden) {
      refreshAll().then(schedulePoll);
    }
  });

  syncPollUI();
  initSession().then(function (ok) {
    if (ok) {
      refreshAll().then(schedulePoll);
    }
  }).catch(function (err) {
    showError("Unable to initialize Fleet Console session (" + (err ? err.message : "unknown error") + ").");
  });
})();
