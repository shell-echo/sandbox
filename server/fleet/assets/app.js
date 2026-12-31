(function () {
  "use strict";

  const POLL_INTERVAL_MS = 5000;
  let csrfToken = "";
  let sessionReady = false;
  let sessionRole = "";
  let pollEnabled = true;
  let loggingOut = false;
  let pollTimer = null;
  let refreshInFlight = false;
  let pendingRefresh = false;
  let listReqSeq = 0;
  let instReqSeq = 0;
  let rtReqSeq = 0;
  let opsReqSeq = 0;
  let detailReqSeq = 0;
  let detailAbort = null;
  let detailState = "idle";
  let detailKind = "workspace";
  let detailErrState = null;
  let drawerReturnFocusEl = null;
  let currentCursor = "";
  let nextCursor = "";
  let instCurrentCursor = "";
  let instNextCursor = "";
  let selectedRef = "";
  let activeTab = "workspaces";
  let currentLang = (navigator.language && navigator.language.toLowerCase().indexOf("zh") === 0) ? "zh" : "en";
  let themeMode = "system";
  const colorSchemeMQ = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  const mobileMQ = window.matchMedia ? window.matchMedia("(max-width: 960px)") : null;
  let lastOverview = null;
  let lastWorkspaceList = null;
  let lastInstanceList = null;
  let lastRuntimes = null;
  let lastOperations = null;
  let lastDetailWS = null;
  let lastDetailInst = null;
  let lastErrorState = null;
  let lastSuccessState = null;
  let modalLangUpdater = null;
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
  let appliedFilters = { state: "", isolation: "", runtime: "", storage: "", capability: "", quarantined: "", anomaly: "", securityOnly: false };
  let instAppliedFilters = { runtime: "", state: "", isolation: "", storage: "" };

  const els = {
    liveDot: document.getElementById("live-dot"),
    postureLabel: document.getElementById("posture-label"),
    subject: document.getElementById("session-subject"),
    refreshBtn: document.getElementById("refresh-btn"),
    togglePollBtn: document.getElementById("toggle-poll-btn"),
    themeToggleBtn: document.getElementById("theme-toggle-btn"),
    logoutBtn: document.getElementById("logout-btn"),
    projBanner: document.getElementById("projection-banner"),
    postureStrip: document.getElementById("posture-strip"),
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
    tabInstances: document.getElementById("tab-instances"),
    tabRuntimes: document.getElementById("tab-runtimes"),
    tabOperations: document.getElementById("tab-operations"),
    activeCapsPills: document.getElementById("active-caps-pills"),
    workspacesPanel: document.getElementById("workspaces-panel"),
    instancesPanel: document.getElementById("instances-panel"),
    runtimesPanel: document.getElementById("runtimes-panel"),
    operationsPanel: document.getElementById("operations-panel"),
    opsMeta: document.getElementById("ops-meta"),
    opsTbody: document.getElementById("operations-tbody"),
    listMeta: document.getElementById("list-meta"),
    filterForm: document.getElementById("filter-form"),
    filterState: document.getElementById("filter-state"),
    filterIso: document.getElementById("filter-isolation"),
    filterRuntime: document.getElementById("filter-runtime"),
    filterStorage: document.getElementById("filter-storage"),
    filterCap: document.getElementById("filter-capability"),
    filterQuar: document.getElementById("filter-quarantined"),
    filterAnom: document.getElementById("filter-anomaly"),
    resetBtn: document.getElementById("reset-filters-btn"),
    tbody: document.getElementById("workspaces-tbody"),
    firstPageBtn: document.getElementById("first-page-btn"),
    nextPageBtn: document.getElementById("next-page-btn"),
    instMeta: document.getElementById("inst-meta"),
    instFilterForm: document.getElementById("inst-filter-form"),
    instFilterRuntime: document.getElementById("inst-filter-runtime"),
    instFilterState: document.getElementById("inst-filter-state"),
    instFilterIso: document.getElementById("inst-filter-isolation"),
    instFilterStorage: document.getElementById("inst-filter-storage"),
    instResetBtn: document.getElementById("inst-reset-filters-btn"),
    instTbody: document.getElementById("instances-tbody"),
    instFirstPageBtn: document.getElementById("inst-first-page-btn"),
    instNextPageBtn: document.getElementById("inst-next-page-btn"),
    rtMeta: document.getElementById("rt-meta"),
    runtimesGrid: document.getElementById("runtimes-grid"),
    catalogMeta: document.getElementById("catalog-meta"),
    catalogTbody: document.getElementById("catalog-tbody"),
    backdrop: document.getElementById("drawer-backdrop"),
    drawer: document.getElementById("detail-drawer"),
    drawerEyebrow: document.getElementById("drawer-eyebrow"),
    drawerTitle: document.getElementById("drawer-title"),
    drawerBody: document.getElementById("drawer-body"),
    closeDrawerBtn: document.getElementById("close-drawer-btn"),
    modalBackdrop: document.getElementById("modal-backdrop"),
    modal: document.getElementById("action-modal"),
    modalEyebrow: document.getElementById("modal-eyebrow"),
    modalTitle: document.getElementById("modal-title"),
    modalBody: document.getElementById("modal-body"),
    closeModalBtn: document.getElementById("close-modal-btn"),
    sidebarShell: document.getElementById("sidebar-shell"),
    sidebar: document.getElementById("app-sidebar"),
    sidebarBackdrop: document.getElementById("sidebar-backdrop"),
    wsDesc: document.getElementById("ws-desc"),
    sidebarToggleBtn: document.getElementById("sidebar-toggle-btn"),
    sidebarBrandBtn: document.getElementById("sidebar-brand-btn"),
    sidebarPostureSub: document.getElementById("sidebar-posture-sub"),
    navWorkspaces: document.getElementById("nav-workspaces"),
    navInstancesWrap: document.getElementById("nav-instances-wrap"),
    navInstances: document.getElementById("nav-instances"),
    navInstCount: document.getElementById("nav-inst-count"),
    navRuntimes: document.getElementById("nav-runtimes"),
    navRTCount: document.getElementById("nav-rt-count"),
    navOperationsWrap: document.getElementById("nav-operations-wrap"),
    navOperations: document.getElementById("nav-operations"),
    navWSCount: document.getElementById("nav-ws-count"),
    navOpsCount: document.getElementById("nav-ops-count"),
    navGroupFleet: document.getElementById("nav-group-fleet"),
    navGroupFleetBtn: document.getElementById("nav-group-fleet-btn"),
    navGroupFilters: document.getElementById("nav-group-filters"),
    navGroupFiltersBtn: document.getElementById("nav-group-filters-btn"),
    sidebarCapsList: document.getElementById("sidebar-caps-list"),
    sidebarRefreshBtn: document.getElementById("sidebar-refresh-btn"),
    sidebarPollBtn: document.getElementById("sidebar-poll-btn"),
    sidebarPollLabel: document.getElementById("sidebar-poll-label"),
    sidebarThemeBtn: document.getElementById("sidebar-theme-btn"),
    sidebarThemeLabel: document.getElementById("sidebar-theme-label"),
    sidebarLangBtn: document.getElementById("sidebar-lang-btn"),
    sidebarLangLabel: document.getElementById("sidebar-lang-label"),
    langToggleBtn: document.getElementById("lang-toggle-btn"),
    langLabel: document.getElementById("lang-label"),
    themeLabel: document.getElementById("theme-label"),
    sidebarAvatar: document.getElementById("sidebar-avatar"),
    sidebarSubject: document.getElementById("sidebar-subject"),
    sidebarRole: document.getElementById("sidebar-role"),
    breadcrumbNav: document.getElementById("breadcrumb-nav"),
    breadcrumbCurrent: document.getElementById("breadcrumb-current"),
    kpiSection: document.getElementById("kpi-section"),
    wsFooterNote: document.getElementById("ws-footer-note")
  };

  const I18N = {
    en: {
      docTitle: "Sandbox · Fleet Console",
      brandSub: "Fleet Console",
      brandSubOps: "Operations Console",
      brandSubRO: "Read-Only Monitor",
      navPlatform: "Navigation",
      navFleetOverview: "Overview",
      navWorkspaces: "Workspaces",
      navInstances: "Instances",
      navRuntimes: "Runtimes & Plugins",
      navOperations: "Activity Log",
      navQuickFilters: "Quick Views",
      qfAll: "All Workspaces",
      qfReady: "Running",
      qfAnomaly: "Needs Attention",
      qfQuarantined: "Isolated",
      qfMicrovm: "MicroVM Only",
      qfSecurity: "Security Blocks",
      navCapabilities: "Features",
      capFencedOps: "Safety Controls",
      capFramePreview: "Screen Snapshot",
      capLiveStream: "Live Desktop / Control",
      capWebMPlayback: "Recordings & Playback",
      capPillOps: "Controls",
      capPillFrame: "Snapshot",
      capPillLiveControl: "Live & Control",
      capPillLiveView: "Live View",
      capPillRecPlay: "Record & Play",
      capPillPlay: "Playback",
      capOn: "On",
      capOff: "Off",
      capControl: "Control",
      capView: "View",
      capRec: "Record",
      capPlay: "Play",
      secRefresh: "Refresh Now",
      pauseAuto: "Pause Auto-Refresh",
      resumeAuto: "Resume Auto-Refresh",
      pauseShort: "Pause",
      resumeShort: "Resume",
      themeSystem: "System",
      themeLight: "Light",
      themeDark: "Dark",
      sidebarThemePrefix: "Theme: ",
      sidebarLangText: "Language: 中文",
      langNext: "中文",
      sanitizedSession: "Active Session",
      breadcrumbRoot: "Sandbox",
      btnRefresh: "Refresh",
      postureModularOne: "1 Feature Active",
      postureModular: "{n} Features Active",
      postureRO: "Read-Only Mode",
      overviewHeading: "Fleet Overview",
      overviewSub: "Monitor active sandbox workspaces, attached tools, and health status. Viewing never interrupts sandboxes or resets idle timeouts.",
      kpiWorkspaces: "Workspaces & Instances",
      kpiSlots: "Total Slots",
      kpiActivity: "Active Exec & Sessions",
      kpiWarmPool: "Warm Standby",
      kpiAnomalies: "Alerts & Security Blocks",
      kpiInstSuffix: "{ws} ws · {inst} inst",
      kpiSlotsSourceSub: "{builtin} built-in · {ext} external",
      kpiActivitySub: "{jobs} exec · {live} live · {leases} lease · {rec} rec",
      kpiAnomSecSub: "{ws} {alertWord} · {q} isolated · {blocks} blocks",
      postureRuntimes: "Runtimes",
      postureStorage: "Storage",
      postureProjected: "Projected Mount",
      postureSnapshots: "Snapshots",
      postureWarm: "Warm",
      postureSnapVal: "{n} snaps ({bytes})",
      filterRuntime: "Runtime",
      filterStorage: "Storage",
      optAllRuntimes: "All runtimes",
      optAllStorage: "All backends",
      colRuntimeIso: "Runtime / Isolation",
      colStorageProjected: "Storage / Projected",
      colEgressActivity: "Egress / Activity",
      colInstanceRef: "Instance ID",
      colWorkload: "Workload",
      colStorage: "Storage",
      colProjectedMount: "Projected Mount",
      colExecBlocks: "Exec / Blocks",
      colUptime: "Uptime",
      colSource: "Source",
      colVersion: "Version",
      colCategory: "Category",
      colAdapter: "Adapter",
      colMount: "Mount",
      colLimits: "Limits",
      colDigest: "Digest",
      instTitle: "Standalone Instances",
      instDesc: "Privacy-safe read-only inventory of standalone /instances sandboxes. Click any row for resource, projected mount, and exec job telemetry.",
      instFooter: "Read-only view · Standalone /instances telemetry never mutates containers or resets activity.",
      emptyInstances: "No standalone instances match your current filters.",
      instDrawerEyebrow: "Instance Details",
      instGone: "This standalone instance is no longer active.",
      instUnavailable: "Unable to load instance details ({msg}).",
      rtTitle: "Runtime Engines",
      rtDesc: "Sanitized runtime health, isolation tier, semantic version, and enabled platform capabilities across active sources.",
      rtMetaCount: "{n} runtimes",
      rtEmpty: "No runtime telemetry reported yet.",
      catTitle: "Capability Catalog & Plugins",
      catDesc: "Compiled built-in presets and external sandbox.capability/v1 plugins with SIGHUP hot-reload revision tracking.",
      catMeta: "Rev {rev} · {builtin} built-in · {plugin} plugins · {enabled} enabled",
      catEmpty: "No capability catalog reported by active sources.",
      catEnabled: "Enabled",
      catDisabled: "Disabled",
      errLoadInstances: "Unable to load standalone instances ({msg}).",
      errLoadRuntimes: "Unable to load runtime and catalog status ({msg}).",
      ariaInspectInst: "Inspect instance {ref}",
      ariaPostureStrip: "Runtime and Storage Posture",
      kvRuntime: "Runtime Engine",
      kvWorkload: "Workload",
      kvUptime: "Uptime",
      secStorage: "Storage & Snapshots",
      secProjectedMount: "Projected Mount",
      secNetwork: "Network & Egress Decisions",
      secFileSecurity: "File Transfer & Security",
      secExecJobs: "Recent Async Exec Jobs",
      lblBackend: "Backend",
      lblSyncState: "Sync State",
      lblTiers: "Storage Tiers",
      lblStorageGen: "Generation / ETag",
      lblSnapshots: "Snapshots",
      lblLastSync: "Last Sync",
      lblDirty: "Dirty Pending",
      lblProjectedMode: "Mount Mode",
      lblProjectedTmpfs: "Tmpfs Ceiling",
      lblProjectedFiles: "Files / RO Lock",
      lblNetMode: "Network Mode",
      lblEgressCounts: "Allow / Deny / Quota / Revoke",
      lblLastBlocked: "Last Blocked",
      lblFileOps: "Read / Write / Delete",
      lblArchiveOps: "Archive Pack / Extract",
      lblTransferBytes: "Transfer RX / TX",
      lblSecBlocks: "Symlink / Path / Perm / Size / Arch",
      lblJobRef: "Job ID",
      lblJobSlot: "Capability",
      lblJobState: "State",
      lblJobExit: "Exit",
      lblJobOut: "Output",
      lblJobDur: "Duration",
      slotProvenance: "Provenance",
      slotUptime: "Uptime",
      slotIdleTTL: "Idle / TTL",
      slotMaxLife: "Max Lifetime",
      slotAdapter: "Adapter",
      slotMount: "Workspace Mount",
      slotDigest: "Spec Digest",
      slotProjectedMount: "Projected Mount",
      slotExecSessions: "Exec / Live / GW / Rec",
      slotCPUPIDsLimit: "CPU / PIDs Limit",
      meterCPU: "CPU",
      meterMem: "Memory",
      meterPIDs: "PIDs",
      leaseActiveBanner: "ControlLease · {holder} · fence #{fence} · TTL {ttl}",
      badgeExecShort: "{n} exec",
      badgeBlocksShort: "{n} blocks",
      rt_docker: "Docker",
      rt_kubernetes: "Kubernetes",
      rt_apple_container: "Apple Container",
      rt_fake: "Fake",
      rt_unknown: "Unknown",
      sto_docker_volume: "Docker Volume",
      sto_posix: "POSIX",
      sto_s3: "Cloud S3",
      sto_pvc: "K8s PVC",
      sto_ephemeral: "Ephemeral",
      sto_unknown: "Unknown",
      sync_local_only: "Local Only",
      sync_hydrated: "Hydrated",
      sync_syncing: "Syncing",
      sync_committed: "Committed",
      sync_commit_pending: "Commit Pending",
      sync_conflict: "Conflict",
      sync_fenced: "Fenced",
      sync_quarantined: "Quarantined",
      sync_unknown: "Unknown",
      pm_disabled: "Disabled",
      pm_ro: "Read-Only",
      pm_rw: "Read-Write",
      pm_unknown: "Unknown",
      nm_air_gapped: "Air-Gapped",
      nm_egress_proxy: "Egress Proxy",
      nm_allowlist: "Allowlist",
      nm_public_web: "Public Web",
      nm_host_default: "Host Default",
      nm_unknown: "Unknown",
      ist_creating: "Creating",
      ist_running: "Running",
      ist_stopped: "Stopped",
      ist_removing: "Removing",
      ist_removed: "Removed",
      ist_failed: "Failed",
      ist_unknown: "Unknown",
      js_pending: "Pending",
      js_running: "Running",
      js_exited: "Exited",
      js_timed_out: "Timed Out",
      js_idle_timed_out: "Idle Timeout",
      js_cancelled: "Cancelled",
      js_failed: "Failed",
      js_reaped: "Reaped",
      js_unknown: "Unknown",
      src_builtin: "Built-in",
      src_plugin: "Plugin",
      src_block: "Block",
      src_config: "Config",
      src_unknown: "Unknown",
      waitingProjection: "Loading status...",
      noWorkspaces: "No workspaces yet",
      noActiveSlots: "No slots attached",
      warmReady: "{n} ready",
      warmSub: "{hits} reused · {cold} {coldWord} · {err} {errWord}",
      warmInactive: "On-Demand",
      warmInactiveSub: "Starts only when requested",
      anomSub: "{ws} {alertWord} · {q} isolated ({n} running)",
      wsTitle: "Workspaces",
      wsDescRO: "Privacy-safe IDs only. Click any row to inspect workspace and slot details.",
      wsDescWithCaps: "Privacy-safe IDs only. Click any row to inspect details or use enabled features ({caps}).",
      optAllStates: "All statuses",
      optAllProfiles: "All levels",
      filterCapability: "Capability",
      filterCapPlaceholder: "Search capability (e.g. coding, browser, full)",
      filterQuarantined: "Isolated",
      filterAnomaly: "Has Alert",
      optAny: "Any",
      optYes: "Yes",
      optNo: "No",
      btnApply: "Filter",
      btnReset: "Reset",
      colResourceRef: "Workspace ID",
      colTenantAlias: "Tenant",
      colState: "Status",
      colHealth: "Health",
      colIsolation: "Isolation",
      colCapabilities: "Capabilities",
      colSlots: "Ready / Slots",
      colEgress: "Network",
      colMaxIdle: "Idle Time",
      colGenRev: "Version",
      wsFooterRO: "Read-only view · Refreshing this page never affects sandbox runtime or idle auto-cleanup.",
      wsFooterOps: "List view is read-only · Refreshing this page never affects sandbox runtime or idle auto-cleanup.",
      btnFirstPage: "First Page",
      btnNextPage: "Next Page",
      listMeta: "{matched} total · showing {showing}",
      revTag: " · Rev {r}",
      emptyWorkspaces: "No workspaces match your current filters.",
      opsTitle: "Activity & Audit Log",
      opsDesc: "Recent history of operator actions, screen snapshots, live control sessions, and recording playback.",
      colTimestamp: "Time (UTC)",
      colActor: "Operator",
      colCapability: "Feature",
      colAction: "Action",
      colTargetRef: "Target",
      colReasonTicket: "Reason / Ticket",
      colOutcome: "Result",
      opsRecordedOne: "1 entry",
      opsRecorded: "{n} entries",
      wordColdOne: "cold start",
      wordColdMany: "cold starts",
      wordErrOne: "error",
      wordErrMany: "errors",
      wordAlertOne: "alert",
      wordAlertMany: "alerts",
      wordSlotOne: "slot",
      wordSlotMany: "slots",
      emptyOps: "No activity recorded yet.",
      statusLiveOk: "Data live & complete",
      statusLiveWarn: "Data syncing / partial",
      projSources: "Sources ",
      projTruncated: "Showing latest subset",
      drawerEyebrow: "Workspace Details",
      modalEyebrow: "Audited Action",
      loadingDetail: "Loading workspace details...",
      wsGone: "This workspace is no longer active.",
      wsUnavailable: "Unable to load workspace details ({msg}).",
      btnRevokeAccess: "Revoke All Access",
      btnDestroyWS: "Delete Workspace",
      kvCluster: "Cluster",
      kvTenant: "Tenant",
      kvGenRev: "Version",
      kvEgress: "Network Policy",
      kvMem: "Memory Limit",
      kvAnomaly: "Has Alert",
      kvQuarantined: "Isolated Container",
      kvCreated: "Created",
      kvUpdated: "Last Updated",
      noSlotsAttached: "No running instances attached.",
      slotAccess: "Access Mode",
      slotIdle: "Idle Time",
      slotMem: "Memory Limit",
      slotEgress: "Network Policy",
      slotWarmPin: "Start / Pin / Stream",
      slotErrCat: "Error Type",
      btnFramePreview: "Snapshot",
      btnLiveTakeover: "Live & Control",
      btnLiveView: "Live View",
      btnRecordings: "Recordings",
      btnRevoke: "Revoke",
      btnDetach: "Remove",
      btnCancel: "Cancel",
      btnClose: "Close",
      btnCaptureFrame: "Take Snapshot",
      btnOpenLive: "Connect Live",
      btnTakeControl: "Take Control",
      btnReleaseView: "Return to View-Only",
      btnResync: "Refresh Screen",
      btnDisconnectRevoke: "Disconnect",
      btnSend: "Send",
      btnStartRec: "Start Recording",
      btnAuthPlay: "Play Recording",
      btnFinalize: "Stop & Save",
      modalOpsEyebrow: "Safety Control",
      modalFrameEyebrow: "On-Demand Screen Snapshot",
      modalLiveEyebrow: "Live Desktop & Control",
      modalRecEyebrow: "Recordings & Playback",
      auditReasonLabel: "Reason (8–256 chars, logged for audit; do not enter secrets)",
      ticketLabel: "Break-Glass Approval Ticket",
      ticketPlaceholder: "Paste approval ticket ID (Solo) or signed break-glass token (Enterprise)",
      protoLabel: "Connection Type",
      protoAuto: "Auto-detect",
      protoTerm: "Interactive Terminal",
      protoRFB: "Live Desktop Screen",
      accessModeLabel: "Starting Mode (Desktop supports switching control on/off anytime)",
      modeViewOpt: "View-only (watch without input)",
      modeCtrlOpt: "Interactive control (mouse & keyboard)",
      frameNotice: "Captures a single live screenshot on demand. No background thumbnails are collected.",
      liveNotice: "Starts in view-only mode by default. Active viewing pauses auto-cleanup until you close this window.",
      loadingRecs: "Loading recordings...",
      noRecs: "No recordings saved for this instance yet.",
      auditDegraded: "Audit log warning",
      st_ready: "Running",
      st_pending: "Pending",
      st_creating: "Starting",
      st_draining: "Draining",
      st_removing: "Removing",
      st_removed: "Removed",
      st_destroying: "Stopping",
      st_destroyed: "Removed",
      st_failed: "Failed",
      st_outcome_unknown: "Needs Check",
      st_unknown: "Unknown",
      hl_healthy: "Healthy",
      hl_degraded: "Degraded",
      hl_quarantined: "Isolated",
      hl_unknown: "Unknown",
      iso_standard: "Standard",
      iso_hardened: "Hardened",
      iso_microvm: "MicroVM",
      iso_unknown: "Unknown",
      net_none: "Default",
      bool_true: "Yes",
      bool_false: "No",
      acc_rw: "Read & Write",
      acc_ro: "Read-Only",
      acc_control: "Interactive Control",
      acc_view: "View-Only",
      role_fleet_admin: "Administrator",
      role_fleet_operator: "Operator",
      role_fleet_viewer: "Viewer",
      err_none: "None",
      warmHit: "Warm",
      coldStart: "Cold",
      pinned: "Pinned",
      unpinned: "Auto-Idle",
      streamLive: "Streaming",
      streamIdle: "Idle",
      out_succeeded: "Succeeded",
      out_attempted: "Attempted",
      out_conflict: "Conflict",
      out_denied: "Denied",
      out_failed: "Failed",
      out_unknown: "Unknown",
      rec_starting: "Starting",
      rec_recording: "Recording",
      rec_finalizing: "Saving",
      rec_ready: "Ready",
      rec_failed: "Failed",
      rec_unknown: "Unknown",
      ariaSidebarNav: "Primary navigation",
      ariaBreadcrumb: "Breadcrumb",
      ariaOverviewSection: "Fleet Overview",
      ariaRfbCanvas: "Live desktop display",
      ariaBrandHome: "Return to all workspaces",
      ariaToggleSidebar: "Toggle sidebar (Ctrl+B)",
      ariaSignOut: "Sign out",
      ariaSwitchLang: "Switch language to Chinese",
      ariaThemeMode: "Theme mode: {mode}. Click to switch.",
      ariaCloseDrawer: "Close details (Esc)",
      ariaCloseModal: "Close dialog (Esc)",
      ariaInspectWS: "Inspect workspace {ref}",
      versionTip: "Generation {g}, Revision {r}",
      slotsTip: "{ready} ready of {total} total {slotWord}",
      errLoadOps: "Unable to load activity log ({msg}).",
      errInitSession: "Unable to start console session ({msg}).",
      errRefresh: "Unable to refresh workspace status ({msg}).",
      errSignOutHttp: "Sign-out failed (HTTP {status}). Your session may still be active; please try again.",
      errSignOutNet: "Sign-out failed due to a network error. Your session may still be active; please try again.",
      errOpFailed: "Action failed.",
      errOpFailedMsg: "Action failed ({msg}).",
      errFrameFailed: "Failed to capture screenshot.",
      errFrameFailedMsg: "Failed to capture screenshot ({msg}).",
      errModeSwitch: "Failed to switch control mode.",
      errModeSwitchMsg: "Failed to switch control mode ({msg}).",
      errRevokeLive: "Failed to disconnect live session ({msg}).",
      errOpenLive: "Failed to open live session.",
      errOpenLiveMsg: "Failed to open live session ({msg}).",
      errStartRec: "Failed to start recording.",
      errStartRecMsg: "Failed to start recording ({msg}).",
      errVideoExpired: "Playback stopped or link expired. Click Play Recording again to continue.",
      errPlayAuth: "Failed to authorize playback.",
      errPlayAuthMsg: "Failed to authorize playback ({msg}).",
      errFinalizeRec: "Failed to stop and save recording.",
      errFinalizeRecMsg: "Failed to stop and save recording ({msg}).",
      errLoadRecs: "Unable to load recordings.",
      errLoadRecsMsg: "Unable to load recordings ({msg}).",
      liveConnecting: "[Session {sid} · {proto}]\nConnecting live stream...\n",
      liveConnected: "[Connected: {proto}]\n",
      liveClosed: "\n[Connection closed (code {code})]\n",
      liveTransportErr: "\n[Connection interrupted]\n",
      liveRfbConnecting: "Connecting to live desktop...",
      liveRfbHandshake: "Connected · initializing desktop display...",
      liveRfbReady: "Live desktop · {w}×{h}",
      liveRfbResized: "Live desktop resized · {w}×{h}",
      liveRfbClosed: "Desktop disconnected (code {code})",
      liveRfbErr: "Desktop connection error",
      liveRfbErrMsg: "Desktop connection error ({msg})",
      opsReasonPlaceholder: "e.g. Stop runaway task during troubleshooting",
      opsConfirmLabel: "Enter workspace ID ({ref}) to confirm",
      opsDoneMsg: "Action completed: {act} (ID: {id})",
      frameReasonPlaceholder: "e.g. Check desktop screen state",
      frameCapturedMeta: "Captured {w}×{h} ({surf}) · {size}",
      liveReasonPlaceholder: "e.g. Inspect interactive session",
      liveModeView: "View-Only Mode",
      liveModeCtrl: "Control Active",
      liveRfbWait: "Connecting to desktop screen...",
      liveRfbReadOnly: "View-only · keyboard and mouse input disabled",
      liveRfbCtrlHint: "Control active · click screen to type · Ctrl+Alt+Esc releases focus",
      liveTermPlaceholder: "Type a command and press Enter (requires control mode)",
      liveRevokedMsg: "Live session disconnected.",
      recReasonPlaceholder: "e.g. Review recorded session",
      recNeedReason: "Please enter a reason (8–256 chars) above first.",
      recPlayMeta: "Playing {ref} · link expires {exp}",
      warnRevokeWS: "Immediately disconnects all active web, live desktop, and recording sessions for {ref}.",
      warnDestroyWS: "Permanently stops all running instances and deletes workspace {ref}. This cannot be undone.",
      warnRevokeSlot: "Immediately disconnects all active access and live streams for this instance.",
      warnDetachSlot: "Disconnects active streams and removes this instance from the workspace."
    },
    zh: {
      docTitle: "Sandbox 控制台",
      brandSub: "沙箱控制台",
      brandSubOps: "实时管理模式",
      brandSubRO: "只读监控模式",
      navPlatform: "导航",
      navFleetOverview: "总览",
      navWorkspaces: "工作区列表",
      navInstances: "独立实例",
      navRuntimes: "运行时与插件",
      navOperations: "操作记录",
      navQuickFilters: "快捷筛选",
      qfAll: "全部工作区",
      qfReady: "运行中",
      qfAnomaly: "存在异常",
      qfQuarantined: "已隔离",
      qfMicrovm: "仅微虚拟机",
      qfSecurity: "安全拦截",
      navCapabilities: "功能模块",
      capFencedOps: "安全管控",
      capFramePreview: "屏幕快照",
      capLiveStream: "实时画面 / 接管",
      capWebMPlayback: "录屏与回放",
      capPillOps: "安全管控",
      capPillFrame: "屏幕快照",
      capPillLiveControl: "实时接管",
      capPillLiveView: "实时观看",
      capPillRecPlay: "录屏回放",
      capPillPlay: "录屏播放",
      capOn: "已开启",
      capOff: "未开启",
      capControl: "可接管",
      capView: "仅观看",
      capRec: "可录制",
      capPlay: "可回放",
      secRefresh: "立即刷新",
      pauseAuto: "暂停自动刷新",
      resumeAuto: "恢复自动刷新",
      pauseShort: "暂停",
      resumeShort: "恢复",
      themeSystem: "跟随系统",
      themeLight: "浅色",
      themeDark: "深色",
      sidebarThemePrefix: "主题：",
      sidebarLangText: "语言：English",
      langNext: "EN",
      sanitizedSession: "当前已登录",
      breadcrumbRoot: "Sandbox",
      btnRefresh: "刷新",
      postureModularOne: "已开启 1 项功能",
      postureModular: "已开启 {n} 项功能",
      postureRO: "只读监控",
      overviewHeading: "运行总览",
      overviewSub: "实时查看沙箱工作区、运行实例与健康状态。页面查看不会打断沙箱任务，也不会影响自动回收。",
      kpiWorkspaces: "工作区与实例",
      kpiSlots: "槽位总数",
      kpiActivity: "活跃任务与会话",
      kpiWarmPool: "预热待命池",
      kpiAnomalies: "异常与安全拦截",
      kpiInstSuffix: "{ws} 工作区 · {inst} 独立实例",
      kpiSlotsSourceSub: "{builtin} 内置 · {ext} 外部插件",
      kpiActivitySub: "{jobs} 任务 · {live} 实时 · {leases} 接管 · {rec} 录屏",
      kpiAnomSecSub: "{ws} 个{alertWord} · {q} 个隔离 · {blocks} 次拦截",
      postureRuntimes: "运行时",
      postureStorage: "存储后端",
      postureProjected: "投影挂载",
      postureSnapshots: "快照总计",
      postureWarm: "预热池",
      postureSnapVal: "{n} 个快照（{bytes}）",
      filterRuntime: "运行时",
      filterStorage: "存储后端",
      optAllRuntimes: "全部运行时",
      optAllStorage: "全部存储",
      colRuntimeIso: "运行时 / 隔离",
      colStorageProjected: "存储 / 投影挂载",
      colEgressActivity: "网络 / 活动",
      colInstanceRef: "实例 ID",
      colWorkload: "工作负载",
      colStorage: "存储",
      colProjectedMount: "投影挂载",
      colExecBlocks: "任务 / 拦截",
      colUptime: "运行时长",
      colSource: "来源",
      colVersion: "版本",
      colCategory: "分类",
      colAdapter: "适配器",
      colMount: "挂载模式",
      colLimits: "资源上限",
      colDigest: "规格摘要",
      instTitle: "独立实例列表",
      instDesc: "只读脱敏展示独立 /instances 沙箱实例。点击任意一行可查看资源占用、投影挂载与异步任务遥测。",
      instFooter: "仅做只读展示 · 查看独立 /instances 实例不会影响容器运行或活动计时。",
      emptyInstances: "当前筛选条件下暂无独立实例。",
      instDrawerEyebrow: "实例详情",
      instGone: "该独立实例已停止或被移除。",
      instUnavailable: "暂时无法加载实例详情（{msg}）。",
      rtTitle: "运行时引擎",
      rtDesc: "展示各数据源的脱敏运行时健康态、隔离级别、语义版本与已启用基础设施能力。",
      rtMetaCount: "共 {n} 个运行时",
      rtEmpty: "暂未上报运行时遥测数据。",
      catTitle: "能力目录与插件清单",
      catDesc: "展示编译后的内置能力预设与外部 sandbox.capability/v1 插件及 SIGHUP 热重载修订号。",
      catMeta: "修订 {rev} · {builtin} 内置 · {plugin} 插件 · {enabled} 已启用",
      catEmpty: "当前数据源未上报能力目录。",
      catEnabled: "已启用",
      catDisabled: "未启用",
      errLoadInstances: "暂时无法加载独立实例列表（{msg}）。",
      errLoadRuntimes: "暂时无法加载运行时与插件目录（{msg}）。",
      ariaInspectInst: "查看独立实例 {ref} 详情",
      ariaPostureStrip: "运行时与存储态势",
      kvRuntime: "运行时引擎",
      kvWorkload: "工作负载",
      kvUptime: "运行时长",
      secStorage: "存储与快照",
      secProjectedMount: "投影挂载",
      secNetwork: "网络与出网决策统计",
      secFileSecurity: "文件传输与安全防护",
      secExecJobs: "最近异步执行任务",
      lblBackend: "存储后端",
      lblSyncState: "同步状态",
      lblTiers: "存储分层",
      lblStorageGen: "存储代际 / ETag",
      lblSnapshots: "快照统计",
      lblLastSync: "最近同步",
      lblDirty: "待提交变更",
      lblProjectedMode: "挂载模式",
      lblProjectedTmpfs: "Tmpfs 上限",
      lblProjectedFiles: "文件数 / 只读锁",
      lblNetMode: "网络模式",
      lblEgressCounts: "放行 / 拒绝 / 配额 / 吊销",
      lblLastBlocked: "最近拦截",
      lblFileOps: "读 / 写 / 删次数",
      lblArchiveOps: "归档打包 / 解压",
      lblTransferBytes: "传输接收 / 发送",
      lblSecBlocks: "软链 / 越界 / 权限 / 超限 / 归档",
      lblJobRef: "任务 ID",
      lblJobSlot: "能力",
      lblJobState: "状态",
      lblJobExit: "退出码",
      lblJobOut: "输出量",
      lblJobDur: "耗时",
      slotProvenance: "能力来源",
      slotUptime: "运行时长",
      slotIdleTTL: "空闲 / 回收阈值",
      slotMaxLife: "最长生命周期",
      slotAdapter: "适配器",
      slotMount: "工作区挂载",
      slotDigest: "规格摘要",
      slotProjectedMount: "投影挂载",
      slotExecSessions: "任务 / 实时 / 网关 / 录屏",
      slotCPUPIDsLimit: "CPU / 进程上限",
      meterCPU: "CPU",
      meterMem: "内存",
      meterPIDs: "进程数",
      leaseActiveBanner: "接管租约 · {holder} · 围栏 #{fence} · 剩余 {ttl}",
      badgeExecShort: "{n} 运行中",
      badgeBlocksShort: "{n} 拦截",
      rt_docker: "Docker",
      rt_kubernetes: "Kubernetes",
      rt_apple_container: "Apple Container",
      rt_fake: "Fake",
      rt_unknown: "未知",
      sto_docker_volume: "Docker 卷",
      sto_posix: "POSIX 本地",
      sto_s3: "云端 S3",
      sto_pvc: "K8s PVC",
      sto_ephemeral: "临时存储",
      sto_unknown: "未知",
      sync_local_only: "仅本地",
      sync_hydrated: "已拉取",
      sync_syncing: "同步中",
      sync_committed: "已提交",
      sync_commit_pending: "待提交",
      sync_conflict: "版本冲突",
      sync_fenced: "已围栏隔离",
      sync_quarantined: "已隔离",
      sync_unknown: "未知",
      pm_disabled: "未挂载",
      pm_ro: "只读",
      pm_rw: "读写",
      pm_unknown: "未知",
      nm_air_gapped: "完全断网",
      nm_egress_proxy: "出网代理",
      nm_allowlist: "白名单",
      nm_public_web: "公网访问",
      nm_host_default: "默认网络",
      nm_unknown: "未知",
      ist_creating: "创建中",
      ist_running: "运行中",
      ist_stopped: "已停止",
      ist_removing: "移除中",
      ist_removed: "已移除",
      ist_failed: "异常失败",
      ist_unknown: "未知",
      js_pending: "排队中",
      js_running: "运行中",
      js_exited: "已结束",
      js_timed_out: "已超时",
      js_idle_timed_out: "空闲超时",
      js_cancelled: "已取消",
      js_failed: "执行失败",
      js_reaped: "已回收",
      js_unknown: "未知",
      src_builtin: "内置",
      src_plugin: "外部插件",
      src_block: "能力块",
      src_config: "配置覆盖",
      src_unknown: "未知",
      waitingProjection: "正在加载数据...",
      noWorkspaces: "暂无工作区",
      noActiveSlots: "暂无槽位",
      warmReady: "{n} 个就绪",
      warmSub: "命中 {hits} · 冷启动 {cold} · 失败 {err}",
      warmInactive: "按需启动",
      warmInactiveSub: "用到时再创建，无常驻开销",
      anomSub: "{ws} 个异常 · {q} 个隔离槽位（{n} 个运行中）",
      wsTitle: "工作区列表",
      wsDescRO: "工作区编号已做隐私脱敏，点击任意一行可查看槽位详情。",
      wsDescWithCaps: "工作区编号已做隐私脱敏。点击任意一行可查看详情并使用已开启功能（{caps}）。",
      optAllStates: "全部状态",
      optAllProfiles: "全部隔离级别",
      filterCapability: "能力类型",
      filterCapPlaceholder: "输入能力名称筛选（如 coding、browser、full）",
      filterQuarantined: "是否隔离",
      filterAnomaly: "存在异常",
      optAny: "不限",
      optYes: "是",
      optNo: "否",
      btnApply: "筛选",
      btnReset: "重置",
      colResourceRef: "工作区 ID",
      colTenantAlias: "所属租户",
      colState: "状态",
      colHealth: "健康度",
      colIsolation: "隔离级别",
      colCapabilities: "已启用能力",
      colSlots: "就绪 / 总槽位",
      colEgress: "网络策略",
      colMaxIdle: "空闲时长",
      colGenRev: "版本",
      wsFooterRO: "仅做只读展示 · 刷新页面不会打断沙箱运行，也不会重置空闲自动回收计时。",
      wsFooterOps: "列表页仅做只读展示 · 刷新页面不会打断沙箱运行，也不会重置空闲自动回收计时。",
      btnFirstPage: "回到首页",
      btnNextPage: "下一页",
      listMeta: "共 {matched} 项 · 当前显示 {showing} 项",
      revTag: " · 修订 {r}",
      emptyWorkspaces: "当前筛选条件下暂无工作区。",
      opsTitle: "操作与审计记录",
      opsDesc: "按时间倒序记录所有管理员操作，包括屏幕快照、实时画面接管、录屏回放与应急处置。",
      colTimestamp: "时间 (UTC)",
      colActor: "操作人",
      colCapability: "功能模块",
      colAction: "具体操作",
      colTargetRef: "操作对象",
      colReasonTicket: "操作说明 / 工单",
      colOutcome: "结果",
      opsRecordedOne: "共 1 条记录",
      opsRecorded: "共 {n} 条记录",
      wordColdOne: "冷启动",
      wordColdMany: "冷启动",
      wordErrOne: "失败",
      wordErrMany: "失败",
      wordAlertOne: "异常",
      wordAlertMany: "异常",
      wordSlotOne: "槽位",
      wordSlotMany: "槽位",
      emptyOps: "暂时还没有操作记录。",
      statusLiveOk: "数据实时正常",
      statusLiveWarn: "数据同步中 / 部分可用",
      projSources: "数据源 ",
      projTruncated: "仅展示最新部分",
      drawerEyebrow: "工作区详情",
      modalEyebrow: "操作确认",
      loadingDetail: "正在加载工作区详情...",
      wsGone: "该工作区已停止或被移除。",
      wsUnavailable: "暂时无法加载工作区详情（{msg}）。",
      btnRevokeAccess: "中断所有访问",
      btnDestroyWS: "删除工作区",
      kvCluster: "所属集群",
      kvTenant: "所属租户",
      kvGenRev: "版本号",
      kvEgress: "网络策略",
      kvMem: "内存上限",
      kvAnomaly: "是否存在异常",
      kvQuarantined: "存在待排查实例",
      kvCreated: "创建时间",
      kvUpdated: "最近更新",
      noSlotsAttached: "当前没有运行中的实例。",
      slotAccess: "访问权限",
      slotIdle: "空闲时长",
      slotMem: "内存上限",
      slotEgress: "网络策略",
      slotWarmPin: "启动方式 / 锁定 / 连接",
      slotErrCat: "错误类型",
      btnFramePreview: "屏幕快照",
      btnLiveTakeover: "实时画面 / 接管",
      btnLiveView: "实时观看",
      btnRecordings: "录屏回放",
      btnRevoke: "中断访问",
      btnDetach: "移除实例",
      btnCancel: "取消",
      btnClose: "关闭",
      btnCaptureFrame: "立即截屏",
      btnOpenLive: "连接实时画面",
      btnTakeControl: "接管键鼠控制",
      btnReleaseView: "切回只读观看",
      btnResync: "刷新画面",
      btnDisconnectRevoke: "断开连接",
      btnSend: "发送",
      btnStartRec: "开始录屏",
      btnAuthPlay: "播放录屏",
      btnFinalize: "停止并保存",
      modalOpsEyebrow: "安全管控",
      modalFrameEyebrow: "按需屏幕快照",
      modalLiveEyebrow: "实时桌面与人工接管",
      modalRecEyebrow: "录屏与回放",
      auditReasonLabel: "操作原因（8～256 字，将记入审计日志，请勿填密钥）",
      ticketLabel: "紧急访问审批票据（Ticket）",
      ticketPlaceholder: "粘贴审批工单号（Solo）或双人签名票据（Enterprise）",
      protoLabel: "连接类型",
      protoAuto: "自动识别",
      protoTerm: "交互式终端",
      protoRFB: "实时图形桌面",
      accessModeLabel: "初始模式（图形桌面连接后可随时切换只读/接管）",
      modeViewOpt: "仅观看（只看不操作）",
      modeCtrlOpt: "人工接管（允许键鼠操作）",
      frameNotice: "仅在点击时抓取单张实时画面，后台不会定时截屏。",
      liveNotice: "默认以只读模式打开；关闭此窗口前会暂停该实例的空闲自动回收。",
      loadingRecs: "正在加载录屏列表...",
      noRecs: "该实例还没有保存的录屏。",
      auditDegraded: "审计日志异常",
      st_ready: "运行中",
      st_pending: "等待中",
      st_creating: "启动中",
      st_draining: "排空中",
      st_removing: "移除中",
      st_removed: "已移除",
      st_destroying: "停止中",
      st_destroyed: "已移除",
      st_failed: "执行失败",
      st_outcome_unknown: "状态待确认",
      st_unknown: "未知",
      hl_healthy: "正常",
      hl_degraded: "降级",
      hl_quarantined: "已隔离",
      hl_unknown: "未知",
      iso_standard: "标准容器",
      iso_hardened: "加固容器",
      iso_microvm: "微虚拟机",
      iso_unknown: "未知",
      net_none: "默认",
      bool_true: "是",
      bool_false: "否",
      acc_rw: "读写",
      acc_ro: "只读",
      acc_control: "可接管",
      acc_view: "仅观看",
      role_fleet_admin: "管理员",
      role_fleet_operator: "运维人员",
      role_fleet_viewer: "只读成员",
      err_none: "无",
      warmHit: "预热命中",
      coldStart: "冷启动",
      pinned: "已防回收",
      unpinned: "自动回收",
      streamLive: "实时连接中",
      streamIdle: "空闲",
      out_succeeded: "成功",
      out_attempted: "已尝试",
      out_conflict: "版本冲突",
      out_denied: "已拒绝",
      out_failed: "失败",
      out_unknown: "未知",
      rec_starting: "启动录制中",
      rec_recording: "录制中",
      rec_finalizing: "保存封装中",
      rec_ready: "可播放",
      rec_failed: "录制失败",
      rec_unknown: "未知",
      ariaSidebarNav: "主导航",
      ariaBreadcrumb: "面包屑导航",
      ariaOverviewSection: "运行总览指标",
      ariaRfbCanvas: "实时图形桌面画面",
      ariaBrandHome: "返回全部工作区",
      ariaToggleSidebar: "收起或展开侧边栏（Ctrl+B）",
      ariaSignOut: "退出登录",
      ariaSwitchLang: "切换为英文界面",
      ariaThemeMode: "当前主题模式：{mode}，点击切换",
      ariaCloseDrawer: "关闭详情抽屉（Esc）",
      ariaCloseModal: "关闭弹窗（Esc）",
      ariaInspectWS: "查看工作区 {ref} 详情",
      versionTip: "代际 g{g}，修订 r{r}",
      slotsTip: "共 {total} 个{slotWord}，其中 {ready} 个就绪",
      errLoadOps: "暂时无法加载操作记录（{msg}）。",
      errInitSession: "无法初始化控制台会话（{msg}）。",
      errRefresh: "暂时无法刷新工作区状态（{msg}）。",
      errSignOutHttp: "退出登录失败（HTTP {status}），当前会话可能仍有效，请重试。",
      errSignOutNet: "网络异常导致退出失败，当前会话可能仍有效，请重试。",
      errOpFailed: "操作执行失败。",
      errOpFailedMsg: "操作执行失败（{msg}）。",
      errFrameFailed: "屏幕快照抓取失败。",
      errFrameFailedMsg: "屏幕快照抓取失败（{msg}）。",
      errModeSwitch: "切换控制模式失败。",
      errModeSwitchMsg: "切换控制模式失败（{msg}）。",
      errRevokeLive: "断开实时连接失败（{msg}）。",
      errOpenLive: "建立实时连接失败。",
      errOpenLiveMsg: "建立实时连接失败（{msg}）。",
      errStartRec: "启动录屏失败。",
      errStartRecMsg: "启动录屏失败（{msg}）。",
      errVideoExpired: "视频播放已中断或播放链接已过期，请重新点击「播放录屏」。",
      errPlayAuth: "获取播放授权失败。",
      errPlayAuthMsg: "获取播放授权失败（{msg}）。",
      errFinalizeRec: "停止并保存录屏失败。",
      errFinalizeRecMsg: "停止并保存录屏失败（{msg}）。",
      errLoadRecs: "暂时无法加载录屏列表。",
      errLoadRecsMsg: "暂时无法加载录屏列表（{msg}）。",
      liveConnecting: "[会话 {sid} · {proto}]\n正在建立实时连接...\n",
      liveConnected: "[已连接：{proto}]\n",
      liveClosed: "\n[连接已关闭（状态码 {code}）]\n",
      liveTransportErr: "\n[实时连接异常中断]\n",
      liveRfbConnecting: "正在连接实时桌面...",
      liveRfbHandshake: "连接已建立 · 正在初始化桌面画面...",
      liveRfbReady: "实时桌面 · {w}×{h}",
      liveRfbResized: "实时桌面分辨率已更新 · {w}×{h}",
      liveRfbClosed: "桌面连接已断开（状态码 {code}）",
      liveRfbErr: "桌面传输连接异常",
      liveRfbErrMsg: "桌面传输连接异常（{msg}）",
      opsReasonPlaceholder: "例如：排查异常进程，需要临时中断访问",
      opsConfirmLabel: "请输入工作区 ID（{ref}）以确认操作",
      opsDoneMsg: "已完成操作：{act}（记录编号：{id}）",
      frameReasonPlaceholder: "例如：查看当前图形界面状态",
      frameCapturedMeta: "已截屏 {w}×{h}（{surf}）· {size}",
      liveReasonPlaceholder: "例如：协助排查交互式任务",
      liveModeView: "仅观看模式",
      liveModeCtrl: "正在人工接管",
      liveRfbWait: "正在连接实时桌面...",
      liveRfbReadOnly: "只读观看 · 服务端已禁止键鼠输入",
      liveRfbCtrlHint: "已接管 · 点击画面即可操作 · 按 Ctrl+Alt+Esc 释放焦点",
      liveTermPlaceholder: "输入命令后按回车发送（需在接管模式下使用）",
      liveRevokedMsg: "已断开实时连接。",
      recReasonPlaceholder: "例如：回看任务执行过程",
      recNeedReason: "请先在上方填写操作原因（8～256 字）。",
      recPlayMeta: "正在播放 {ref} · 播放链接将于 {exp} 过期",
      warnRevokeWS: "将立即断开工作区 {ref} 下所有活跃的网页访问、实时桌面与录屏连接。",
      warnDestroyWS: "将永久停止并删除工作区 {ref} 及其所有运行实例，此操作不可撤销。",
      warnRevokeSlot: "将立即断开该实例上所有活跃的访问连接与实时画面。",
      warnDetachSlot: "将断开该实例的活跃连接，并从工作区中移除该实例。"
    }
  };

  function labelEnum(prefix, v) {
    if (!v) return t(prefix + "unknown");
    const key = prefix + v;
    const pack = I18N[currentLang] || I18N.en;
    if (pack[key] !== undefined || I18N.en[key] !== undefined) {
      return t(key);
    }
    return String(v);
  }
  function labelState(v) { return labelEnum("st_", v); }
  function labelHealth(v) { return labelEnum("hl_", v); }
  function labelIso(v) { return labelEnum("iso_", v); }
  function labelRuntime(v) { return labelEnum("rt_", v); }
  function labelStorage(v) { return labelEnum("sto_", v); }
  function labelSync(v) { return labelEnum("sync_", v); }
  function labelProjectedMountMode(v) { return labelEnum("pm_", v); }
  function labelNetMode(v) { return labelEnum("nm_", v); }
  function labelInstState(v) { return labelEnum("ist_", v); }
  function labelJobState(v) { return labelEnum("js_", v); }
  function labelCapSource(v) { return labelEnum("src_", v); }
  function labelNet(v) { return (!v || v === "none") ? t("net_none") : v; }
  function labelAccess(v) {
    if (v === "rw") return t("acc_rw");
    if (v === "ro") return t("acc_ro");
    if (v === "control") return t("acc_control");
    if (v === "view") return t("acc_view");
    return v || "-";
  }
  function labelRole(v) {
    if (!v) return t("sanitizedSession");
    const key = "role_" + v;
    return (I18N[currentLang] && I18N[currentLang][key]) ? t(key) : v;
  }
  function labelErrCat(v) { return (!v || v === "none") ? t("err_none") : v; }
  function labelOutcome(v) { return labelEnum("out_", v); }
  function labelRecState(v) { return labelEnum("rec_", v); }

  function t(key, vars) {
    const pack = I18N[currentLang] || I18N.en;
    let out = pack[key] !== undefined ? pack[key] : (I18N.en[key] !== undefined ? I18N.en[key] : key);
    if (vars) {
      Object.keys(vars).forEach(function (k) {
        out = out.split("{" + k + "}").join(String(vars[k]));
      });
    }
    return out;
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showError(msg) {
    lastErrorState = { raw: msg };
    els.errBanner.textContent = msg;
    els.errBanner.hidden = false;
  }

  function showErrorKey(key, vars) {
    lastErrorState = { key: key, vars: vars };
    els.errBanner.textContent = t(key, vars);
    els.errBanner.hidden = false;
  }

  function clearError() {
    lastErrorState = null;
    els.errBanner.textContent = "";
    els.errBanner.hidden = true;
  }

  function showSuccess(msg) {
    if (!els.okBanner) return;
    lastSuccessState = { raw: msg };
    els.okBanner.textContent = msg;
    els.okBanner.hidden = false;
  }

  function showSuccessKey(key, vars) {
    if (!els.okBanner) return;
    lastSuccessState = { key: key, vars: vars };
    els.okBanner.textContent = t(key, vars);
    els.okBanner.hidden = false;
  }

  function clearSuccess() {
    lastSuccessState = null;
    if (!els.okBanner) return;
    els.okBanner.textContent = "";
    els.okBanner.hidden = true;
  }

  function syncPollUI() {
    els.togglePollBtn.textContent = pollEnabled ? t("pauseShort") : t("resumeShort");
    if (els.sidebarPollLabel) {
      els.sidebarPollLabel.textContent = pollEnabled ? t("pauseAuto") : t("resumeAuto");
    }
    if (els.liveDot) {
      els.liveDot.className = pollEnabled ? "dot live" : "dot";
    }
  }

  function applyThemeMode() {
    const resolved = themeMode === "system"
      ? (colorSchemeMQ && colorSchemeMQ.matches ? "dark" : "light")
      : themeMode;
    document.documentElement.dataset.themeMode = themeMode;
    document.documentElement.dataset.theme = resolved;
    syncThemeUI();
  }

  function syncThemeUI() {
    const label = themeMode === "system"
      ? t("themeSystem")
      : (themeMode === "light" ? t("themeLight") : t("themeDark"));
    const aria = t("ariaThemeMode", { mode: label });
    if (els.themeLabel) {
      els.themeLabel.textContent = label;
    }
    if (els.themeToggleBtn) {
      els.themeToggleBtn.setAttribute("aria-label", aria);
      els.themeToggleBtn.title = aria;
    }
    if (els.sidebarThemeLabel) {
      els.sidebarThemeLabel.textContent = t("sidebarThemePrefix") + label;
    }
    if (els.sidebarThemeBtn) {
      els.sidebarThemeBtn.setAttribute("aria-label", aria);
      els.sidebarThemeBtn.title = aria;
    }
  }

  function syncSidebarA11y() {
    if (!els.sidebarShell) return;
    const isMobile = Boolean(mobileMQ && mobileMQ.matches);
    const isOpen = isMobile
      ? els.sidebarShell.classList.contains("sidebar-mobile-open")
      : !els.sidebarShell.classList.contains("sidebar-collapsed");
    if (els.sidebarToggleBtn) {
      els.sidebarToggleBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");
    }
    if (els.sidebar) {
      if (!isOpen && els.sidebar.contains(document.activeElement) && els.sidebarToggleBtn && typeof els.sidebarToggleBtn.focus === "function") {
        try { els.sidebarToggleBtn.focus(); } catch (_ignored) {}
      }
      els.sidebar.inert = !isOpen;
      els.sidebar.setAttribute("aria-hidden", isOpen ? "false" : "true");
    }
  }

  function renderDetailStatusMessage() {
    clearNode(els.drawerBody);
    const p = document.createElement("p");
    if (detailState === "loading") {
      p.className = "muted";
      p.textContent = t("loadingDetail");
    } else if (detailState === "error" && detailErrState) {
      p.className = detailErrState.is404 ? "muted" : "error-text";
      if (detailKind === "instance") {
        p.textContent = detailErrState.is404
          ? t("instGone")
          : t("instUnavailable", { msg: detailErrState.msg });
      } else {
        p.textContent = detailErrState.is404
          ? t("wsGone")
          : t("wsUnavailable", { msg: detailErrState.msg });
      }
    }
    els.drawerBody.appendChild(p);
  }

  function breadcrumbLabelForTab(tab) {
    if (tab === "instances") return t("navInstances");
    if (tab === "runtimes") return t("navRuntimes");
    if (tab === "operations") return t("navOperations");
    return t("navWorkspaces");
  }

  function applyLanguage() {
    document.documentElement.lang = currentLang === "zh" ? "zh-CN" : "en";
    document.title = t("docTitle");
    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      const k = node.getAttribute("data-i18n");
      if (k) node.textContent = t(k);
    });
    if (els.filterCap) {
      els.filterCap.placeholder = t("filterCapPlaceholder");
    }
    if (els.langLabel) {
      els.langLabel.textContent = t("langNext");
    }
    if (els.langToggleBtn) {
      els.langToggleBtn.setAttribute("aria-label", t("ariaSwitchLang"));
      els.langToggleBtn.title = t("ariaSwitchLang");
    }
    if (els.sidebarLangLabel) {
      els.sidebarLangLabel.textContent = t("sidebarLangText");
    }
    if (els.sidebarLangBtn) {
      els.sidebarLangBtn.setAttribute("aria-label", t("ariaSwitchLang"));
      els.sidebarLangBtn.title = t("ariaSwitchLang");
    }
    if (els.sidebar) {
      els.sidebar.setAttribute("aria-label", t("ariaSidebarNav"));
    }
    if (els.breadcrumbNav) {
      els.breadcrumbNav.setAttribute("aria-label", t("ariaBreadcrumb"));
    }
    if (els.kpiSection) {
      els.kpiSection.setAttribute("aria-label", t("ariaOverviewSection"));
    }
    if (els.sidebarBrandBtn) {
      els.sidebarBrandBtn.title = t("ariaBrandHome");
    }
    if (els.sidebarToggleBtn) {
      els.sidebarToggleBtn.setAttribute("aria-label", t("ariaToggleSidebar"));
      els.sidebarToggleBtn.title = t("ariaToggleSidebar");
    }
    if (els.logoutBtn) {
      els.logoutBtn.setAttribute("aria-label", t("ariaSignOut"));
      els.logoutBtn.title = t("ariaSignOut");
    }
    if (els.closeDrawerBtn) {
      els.closeDrawerBtn.setAttribute("aria-label", t("ariaCloseDrawer"));
      els.closeDrawerBtn.title = t("ariaCloseDrawer");
    }
    if (els.drawer) {
      els.drawer.setAttribute("aria-label", detailKind === "instance" ? t("instDrawerEyebrow") : t("drawerEyebrow"));
    }
    if (els.drawerEyebrow) {
      els.drawerEyebrow.textContent = detailKind === "instance" ? t("instDrawerEyebrow") : t("drawerEyebrow");
    }
    if (els.postureStrip) {
      els.postureStrip.setAttribute("aria-label", t("ariaPostureStrip"));
    }
    if (els.closeModalBtn) {
      els.closeModalBtn.setAttribute("aria-label", t("ariaCloseModal"));
      els.closeModalBtn.title = t("ariaCloseModal");
    }
    if (els.breadcrumbCurrent) {
      els.breadcrumbCurrent.textContent = breadcrumbLabelForTab(activeTab);
    }
    syncPollUI();
    syncThemeUI();
    syncCapabilitiesUI();
    if (els.sidebarRole && sessionRole) {
      els.sidebarRole.textContent = labelRole(sessionRole);
    }
    if (lastErrorState && !els.errBanner.hidden && lastErrorState.key) {
      els.errBanner.textContent = t(lastErrorState.key, lastErrorState.vars);
    }
    if (lastSuccessState && els.okBanner && !els.okBanner.hidden && lastSuccessState.key) {
      els.okBanner.textContent = t(lastSuccessState.key, lastSuccessState.vars);
    }
    if (lastOverview) renderOverview(lastOverview);
    if (lastWorkspaceList) renderWorkspaceList(lastWorkspaceList, true);
    if (lastInstanceList) renderInstanceList(lastInstanceList, true);
    if (lastRuntimes) renderRuntimes(lastRuntimes);
    if (lastOperations) renderOperations(lastOperations);
    if (!els.drawer.hidden) {
      if (detailState === "ready") {
        if (detailKind === "instance" && lastDetailInst && lastDetailInst.instance_ref === selectedRef) {
          renderInstanceDetail(lastDetailInst);
        } else if (detailKind === "workspace" && lastDetailWS && lastDetailWS.resource_ref === selectedRef) {
          renderDetail(lastDetailWS);
        }
      } else if (detailState === "loading" || detailState === "error") {
        renderDetailStatusMessage();
      }
    }
    if (!els.modal.hidden && typeof modalLangUpdater === "function") {
      try { modalLangUpdater(); } catch (_ignored) {}
    }
  }

  function closeMobileSidebar() {
    if (!els.sidebarShell) return;
    els.sidebarShell.classList.remove("sidebar-mobile-open");
    if (els.sidebarBackdrop) {
      els.sidebarBackdrop.hidden = true;
    }
    syncSidebarA11y();
  }

  function toggleSidebar() {
    if (!els.sidebarShell) return;
    if (mobileMQ && mobileMQ.matches) {
      const opening = !els.sidebarShell.classList.contains("sidebar-mobile-open");
      els.sidebarShell.classList.toggle("sidebar-mobile-open", opening);
      if (els.sidebarBackdrop) {
        els.sidebarBackdrop.hidden = !opening;
      }
      syncSidebarA11y();
      return;
    }
    els.sidebarShell.classList.toggle("sidebar-collapsed");
    syncSidebarA11y();
  }

  function syncQuickFilterNav(activeKey) {
    document.querySelectorAll("[data-quick-filter]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-quick-filter") === activeKey);
    });
  }

  function applyQuickFilter(key) {
    els.filterState.value = "";
    els.filterIso.value = "";
    if (els.filterRuntime) els.filterRuntime.value = "";
    if (els.filterStorage) els.filterStorage.value = "";
    els.filterCap.value = "";
    els.filterQuar.value = "";
    els.filterAnom.value = "";
    let secOnly = false;
    if (key === "ready") {
      els.filterState.value = "ready";
    } else if (key === "anomaly") {
      els.filterAnom.value = "true";
    } else if (key === "quarantined") {
      els.filterQuar.value = "true";
    } else if (key === "microvm") {
      els.filterIso.value = "microvm";
    } else if (key === "security") {
      secOnly = true;
    }
    appliedFilters = {
      state: els.filterState.value,
      isolation: els.filterIso.value,
      runtime: "",
      storage: "",
      capability: "",
      quarantined: els.filterQuar.value,
      anomaly: els.filterAnom.value,
      securityOnly: secOnly
    };
    syncQuickFilterNav(key);
    if (activeTab !== "workspaces") {
      switchTab("workspaces");
    }
    clearCursorsAndDisablePagination();
    listReqSeq++;
    refreshAll();
    closeMobileSidebar();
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
    if (caps.ops && caps.ops.available) activeNames.push(t("capPillOps"));
    if (caps.frame_preview && caps.frame_preview.available) activeNames.push(t("capPillFrame"));
    if (caps.live && caps.live.available) activeNames.push(caps.live.takeover_authorized ? t("capPillLiveControl") : t("capPillLiveView"));
    if (caps.playback && caps.playback.available) activeNames.push(caps.playback.control_authorized ? t("capPillRecPlay") : t("capPillPlay"));

    if (els.postureLabel) {
      els.postureLabel.textContent = activeNames.length === 0
        ? t("postureRO")
        : (activeNames.length === 1 ? t("postureModularOne") : t("postureModular", { n: activeNames.length }));
    }
    if (els.sidebarPostureSub) {
      els.sidebarPostureSub.textContent = activeNames.length ? t("brandSubOps") : t("brandSubRO");
    }
    if (els.wsDesc) {
      els.wsDesc.textContent = activeNames.length
        ? t("wsDescWithCaps", { caps: activeNames.join(currentLang === "zh" ? "、" : ", ") })
        : t("wsDescRO");
    }
    if (els.wsFooterNote) {
      els.wsFooterNote.textContent = activeNames.length ? t("wsFooterOps") : t("wsFooterRO");
    }
    const showOps = Boolean(caps.audit_ledger || activeNames.length > 0);
    if (els.navOperationsWrap) {
      els.navOperationsWrap.hidden = !showOps;
    }
    if (els.tabOperations) {
      els.tabOperations.hidden = !showOps;
    }
    if (!showOps && activeTab === "operations") {
      switchTab("workspaces");
    }
    if (els.sidebarCapsList) {
      clearNode(els.sidebarCapsList);
      const capItems = [
        { label: t("capFencedOps"), on: Boolean(caps.ops && caps.ops.available), tag: (caps.ops && caps.ops.available) ? t("capOn") : t("capOff") },
        { label: t("capFramePreview"), on: Boolean(caps.frame_preview && caps.frame_preview.available), tag: (caps.frame_preview && caps.frame_preview.available) ? t("capOn") : t("capOff") },
        { label: t("capLiveStream"), on: Boolean(caps.live && caps.live.available), tag: (caps.live && caps.live.available) ? (caps.live.takeover_authorized ? t("capControl") : t("capView")) : t("capOff") },
        { label: t("capWebMPlayback"), on: Boolean(caps.playback && caps.playback.available), tag: (caps.playback && caps.playback.available) ? (caps.playback.control_authorized ? t("capRec") : t("capPlay")) : t("capOff") }
      ];
      capItems.forEach(function (item) {
        const li = document.createElement("li");
        const row = document.createElement("div");
        row.className = "nav-item nav-item-sm nav-item-static";
        const dot = document.createElement("span");
        dot.className = item.on ? "dot ok" : "dot";
        const lbl = document.createElement("span");
        lbl.className = "nav-label";
        lbl.textContent = item.label;
        const badge = document.createElement("span");
        badge.className = item.on ? "cap-state-label cap-on" : "cap-state-label";
        badge.textContent = item.tag;
        row.append(dot, lbl, badge);
        li.appendChild(row);
        els.sidebarCapsList.appendChild(li);
      });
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
        els.activeCapsPills.appendChild(makeBadge(t("auditDegraded"), "bad"));
      }
    }
  }

  function switchTab(tab) {
    activeTab = tab;
    const isWS = tab === "workspaces";
    const isInst = tab === "instances";
    const isRT = tab === "runtimes";
    const isOps = tab === "operations";

    const setTabBtn = function (btn, active) {
      if (!btn) return;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    };
    setTabBtn(els.tabWorkspaces, isWS);
    setTabBtn(els.tabInstances, isInst);
    setTabBtn(els.tabRuntimes, isRT);
    setTabBtn(els.tabOperations, isOps);

    const setNavBtn = function (btn, active) {
      if (!btn) return;
      btn.classList.toggle("active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    };
    setNavBtn(els.navWorkspaces, isWS);
    setNavBtn(els.navInstances, isInst);
    setNavBtn(els.navRuntimes, isRT);
    setNavBtn(els.navOperations, isOps);

    if (els.breadcrumbCurrent) {
      els.breadcrumbCurrent.textContent = breadcrumbLabelForTab(tab);
    }
    if (els.workspacesPanel) els.workspacesPanel.hidden = !isWS;
    if (els.instancesPanel) els.instancesPanel.hidden = !isInst;
    if (els.runtimesPanel) els.runtimesPanel.hidden = !isRT;
    if (els.operationsPanel) els.operationsPanel.hidden = !isOps;
    closeMobileSidebar();
    if (isInst) {
      refreshInstances();
    } else if (isRT) {
      refreshRuntimes();
    } else if (isOps) {
      refreshOperations();
    }
  }

  async function refreshOperations() {
    if (!sessionReady || !els.opsTbody) return;
    const reqSeq = ++opsReqSeq;
    try {
      const data = await apiGet("/api/v1/operations?limit=100");
      if (!data || reqSeq !== opsReqSeq) return;
      renderOperations(data);
    } catch (err) {
      if (reqSeq === opsReqSeq) {
        showErrorKey("errLoadOps", { msg: err ? err.message : "unknown error" });
      }
    }
  }

  function renderOperations(data) {
    lastOperations = data;
    clearNode(els.opsTbody);
    const totalOps = Number(data.total || 0);
    els.opsMeta.textContent = totalOps === 1 ? t("opsRecordedOne") : t("opsRecorded", { n: totalOps });
    if (els.navOpsCount) {
      els.navOpsCount.textContent = String(data.total || 0);
    }
    if (!data.items || data.items.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "empty-cell";
      td.textContent = t("emptyOps");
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
      tdReason.className = "ops-reason-cell";
      tdReason.textContent = op.ticket_id ? ("[" + op.ticket_id + "] " + (op.reason || "")) : (op.reason || "-");

      const tdOutcome = document.createElement("td");
      const variant = op.outcome === "succeeded"
        ? "ok"
        : ((op.outcome === "conflict" || op.outcome === "attempted") ? "warn" : "bad");
      tdOutcome.appendChild(makeBadge(labelOutcome(op.outcome), variant));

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
      isWarn ? t("statusLiveWarn") : t("statusLiveOk"),
      t("projSources") + cov.available_sources + "/" + cov.expected_sources
    ];
    if (proj.as_of) {
      segments.push(formatShortTime(proj.as_of));
    }
    if (proj.truncated) {
      segments.push(t("projTruncated"));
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

  function renderPostureStrip(data) {
    if (!els.postureStrip) return;
    clearNode(els.postureStrip);
    const groups = [];

    if (Array.isArray(data.runtimes) && data.runtimes.length > 0) {
      const grp = document.createElement("div");
      grp.className = "posture-group";
      const lbl = document.createElement("span");
      lbl.className = "posture-label";
      lbl.textContent = t("postureRuntimes");
      grp.appendChild(lbl);
      data.runtimes.forEach(function (rt) {
        const pill = document.createElement("span");
        pill.className = "posture-pill";
        const dot = document.createElement("span");
        dot.className = rt.healthy ? "dot ok" : "dot bad";
        const txt = document.createElement("span");
        const ver = (rt.version && rt.version !== "unknown") ? (" " + rt.version) : "";
        const prefix = rt.cluster_alias ? (rt.cluster_alias + " · ") : "";
        txt.textContent = prefix + rt.runtime_kind + ver + " · " + rt.isolation_profile;
        pill.append(dot, txt);
        grp.appendChild(pill);
      });
      groups.push(grp);
    }

    if (data.workspaces_by_storage && Object.keys(data.workspaces_by_storage).length > 0) {
      const grp = document.createElement("div");
      grp.className = "posture-group";
      const lbl = document.createElement("span");
      lbl.className = "posture-label";
      lbl.textContent = t("postureStorage");
      grp.appendChild(lbl);
      Object.keys(data.workspaces_by_storage).sort().forEach(function (k) {
        const pill = document.createElement("span");
        pill.className = "posture-pill";
        pill.textContent = labelStorage(k) + ": " + data.workspaces_by_storage[k];
        grp.appendChild(pill);
      });
      groups.push(grp);
    }

    if (data.projected_mounts_by_mode && Object.keys(data.projected_mounts_by_mode).length > 0) {
      const grp = document.createElement("div");
      grp.className = "posture-group";
      const lbl = document.createElement("span");
      lbl.className = "posture-label";
      lbl.textContent = t("postureProjected");
      grp.appendChild(lbl);
      Object.keys(data.projected_mounts_by_mode).sort().forEach(function (k) {
        if (k === "disabled") return;
        const pill = document.createElement("span");
        pill.className = "posture-pill";
        pill.textContent = "Projected (" + k + "): " + data.projected_mounts_by_mode[k];
        grp.appendChild(pill);
      });
      if (grp.childNodes.length > 1) {
        groups.push(grp);
      }
    }

    if (data.snapshots && data.snapshots.available) {
      const grp = document.createElement("div");
      grp.className = "posture-group";
      const lbl = document.createElement("span");
      lbl.className = "posture-label";
      lbl.textContent = t("postureSnapshots");
      const pill = document.createElement("span");
      pill.className = "posture-pill";
      pill.textContent = t("postureSnapVal", {
        n: data.snapshots.total_count || 0,
        bytes: formatBytes(data.snapshots.total_archive_bytes || 0)
      });
      grp.append(lbl, pill);
      groups.push(grp);
    }

    if (data.warm_pool) {
      const grp = document.createElement("div");
      grp.className = "posture-group";
      const lbl = document.createElement("span");
      lbl.className = "posture-label";
      lbl.textContent = t("postureWarm");
      const pill = document.createElement("span");
      pill.className = "posture-pill";
      pill.textContent = data.warm_pool.available
        ? t("warmReady", { n: data.warm_pool.total_ready || 0 })
        : t("warmInactive");
      grp.append(lbl, pill);
      groups.push(grp);
    }

    if (groups.length === 0) {
      els.postureStrip.hidden = true;
      return;
    }
    groups.forEach(function (g, idx) {
      if (idx > 0) {
        const sep = document.createElement("span");
        sep.className = "posture-sep";
        sep.setAttribute("aria-hidden", "true");
        els.postureStrip.appendChild(sep);
      }
      els.postureStrip.appendChild(g);
    });
    els.postureStrip.hidden = false;
  }

  function renderOverview(data) {
    lastOverview = data;
    renderProjectionBanner(data.projection);
    renderPostureStrip(data);

    const wsTotal = Number(data.workspaces_total || 0);
    const instTotal = Number(data.instances_total || 0);
    const rtCount = Array.isArray(data.runtimes) ? data.runtimes.length : 0;

    if (els.navWSCount) els.navWSCount.textContent = String(wsTotal);
    if (els.navInstCount) els.navInstCount.textContent = String(instTotal);
    if (els.navRTCount) els.navRTCount.textContent = String(rtCount);

    const showInst = instTotal > 0 || (wsTotal === 0 && rtCount > 0);
    if (els.navInstancesWrap) els.navInstancesWrap.hidden = !showInst;
    if (els.tabInstances) els.tabInstances.hidden = !showInst;

    els.kpiWS.textContent = instTotal > 0 ? (wsTotal + " / " + instTotal) : String(wsTotal);
    if (instTotal > 0) {
      els.kpiWSSub.textContent = t("kpiInstSuffix", { ws: wsTotal, inst: instTotal });
    } else {
      els.kpiWSSub.textContent = formatStateCounts(data.workspaces_by_state, t("noWorkspaces"));
    }

    els.kpiSlots.textContent = String(data.slots_total || 0);
    if (data.slots_by_source && Object.keys(data.slots_by_source).length > 0) {
      const builtinN = Number(data.slots_by_source.builtin || 0);
      const extN = Math.max(0, Number(data.slots_total || 0) - builtinN);
      els.kpiSlotsSub.textContent = t("kpiSlotsSourceSub", { builtin: builtinN, ext: extN });
    } else {
      els.kpiSlotsSub.textContent = formatCounts(data.slots_by_capability, t("noActiveSlots"));
    }

    const activeExec = (data.exec_jobs && Number(data.exec_jobs.active || 0)) || 0;
    const sess = data.sessions || null;
    const activeLive = sess ? Number(sess.active_live_conns || 0) : 0;
    const activeLeases = sess ? Number(sess.active_control_leases || 0) : 0;
    const activeRec = sess ? Number(sess.active_recordings || 0) : 0;
    const activeGW = sess ? Number(sess.active_gateway_conns || 0) : 0;
    const hasActivityTelemetry = Boolean(data.exec_jobs || data.sessions);

    if (hasActivityTelemetry) {
      els.kpiWarm.textContent = String(activeExec) + " / " + String(activeLive + activeGW + activeRec);
      els.kpiWarmSub.textContent = t("kpiActivitySub", {
        jobs: activeExec,
        live: activeLive + activeGW,
        leases: activeLeases,
        rec: activeRec
      });
    } else if (data.warm_pool && data.warm_pool.available) {
      els.kpiWarm.textContent = t("warmReady", { n: data.warm_pool.total_ready });
      const coldN = Number(data.warm_pool.cold_fallbacks || 0);
      const errN = Number(data.warm_pool.create_errors || 0);
      els.kpiWarmSub.textContent = t("warmSub", {
        hits: data.warm_pool.claim_hits,
        cold: coldN,
        coldWord: coldN === 1 ? t("wordColdOne") : t("wordColdMany"),
        err: errN,
        errWord: errN === 1 ? t("wordErrOne") : t("wordErrMany")
      });
    } else {
      els.kpiWarm.textContent = t("warmInactive");
      els.kpiWarmSub.textContent = t("warmInactiveSub");
    }

    const fileSecBlocks = data.file_security
      ? (Number(data.file_security.symlink_blocked || 0) +
         Number(data.file_security.path_traversal_blocked || 0) +
         Number(data.file_security.permission_denied || 0) +
         Number(data.file_security.size_limit_blocked || 0) +
         Number(data.file_security.archive_rejected || 0))
      : 0;
    const totalSecBlocks = fileSecBlocks + Number(data.egress_blocked_total || 0);
    const anomN = Number(data.anomaly_workspaces || 0);
    const qN = Number(data.quarantined_slots || 0);
    els.kpiAnom.textContent = totalSecBlocks > 0
      ? (String(anomN + qN) + " / " + String(totalSecBlocks))
      : (String(anomN) + " / " + String(qN));
    if (totalSecBlocks > 0) {
      els.kpiAnomSub.textContent = t("kpiAnomSecSub", {
        ws: anomN,
        alertWord: anomN === 1 ? t("wordAlertOne") : t("wordAlertMany"),
        q: qN,
        blocks: totalSecBlocks
      });
    } else {
      els.kpiAnomSub.textContent = t("anomSub", {
        ws: anomN,
        alertWord: anomN === 1 ? t("wordAlertOne") : t("wordAlertMany"),
        q: qN,
        n: data.quarantined_running
      });
    }
  }

  function formatStateCounts(mapObj, emptyText) {
    if (!mapObj) return emptyText;
    const entries = Object.keys(mapObj).sort().map(function (k) {
      return labelState(k) + ": " + mapObj[k];
    });
    return entries.length ? entries.join(" · ") : emptyText;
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

  function jobStateVariant(st) {
    if (st === "running" || st === "pending") return "warn";
    if (st === "exited") return "ok";
    if (st === "timed_out" || st === "idle_timed_out" || st === "failed" || st === "reaped") return "bad";
    return "muted";
  }

  function syncStateVariant(st) {
    if (st === "committed" || st === "hydrated" || st === "local_only") return "ok";
    if (st === "syncing" || st === "commit_pending") return "warn";
    if (st === "conflict" || st === "fenced" || st === "quarantined") return "bad";
    return "muted";
  }

  function renderWorkspaceList(data, isLangRerender) {
    lastWorkspaceList = data;
    clearNode(els.tbody);
    if (!isLangRerender) {
      nextCursor = data.next_cursor || "";
      els.firstPageBtn.disabled = currentCursor === "";
      els.nextPageBtn.disabled = nextCursor === "";
    }
    const rawItems = Array.isArray(data.items) ? data.items : [];
    const items = appliedFilters.securityOnly
      ? rawItems.filter(function (ws) { return Number(ws.security_blocks || 0) > 0 || Number(ws.egress_blocked || 0) > 0; })
      : rawItems;

    const revSuffix = (data.projection && data.projection.revision !== undefined) ? t("revTag", { r: data.projection.revision }) : "";
    els.listMeta.textContent = t("listMeta", { matched: appliedFilters.securityOnly ? items.length : data.total_matched, showing: items.length }) + revSuffix;

    if (items.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 11;
      td.className = "empty-cell";
      td.textContent = t("emptyWorkspaces");
      tr.appendChild(td);
      els.tbody.appendChild(tr);
      return;
    }

    items.forEach(function (ws) {
      const tr = document.createElement("tr");
      tr.className = "clickable-row" + (detailKind === "workspace" && ws.resource_ref === selectedRef && !els.drawer.hidden ? " selected-row" : "");
      tr.dataset.ref = ws.resource_ref;
      tr.addEventListener("click", function (ev) {
        if (ev.target && ev.target.closest && ev.target.closest("button")) return;
        openDetail(ws.resource_ref);
      });

      const tdRef = document.createElement("td");
      const refBtn = document.createElement("button");
      refBtn.type = "button";
      refBtn.className = "ref-code ref-btn";
      refBtn.textContent = ws.resource_ref;
      refBtn.setAttribute("aria-label", t("ariaInspectWS", { ref: ws.resource_ref }));
      refBtn.addEventListener("click", function () { openDetail(ws.resource_ref); });
      tdRef.appendChild(refBtn);
      if (ws.cluster_alias) {
        const clusterChip = document.createElement("span");
        clusterChip.className = "cap-chip";
        clusterChip.textContent = ws.cluster_alias;
        tdRef.appendChild(document.createTextNode(" "));
        tdRef.appendChild(clusterChip);
      }

      const tdTenant = document.createElement("td");
      tdTenant.className = "mono-text";
      tdTenant.textContent = ws.tenant_alias;

      const tdState = document.createElement("td");
      tdState.appendChild(makeBadge(labelState(ws.state), stateVariant(ws.state, ws.anomaly)));

      const tdHealth = document.createElement("td");
      tdHealth.appendChild(makeBadge(labelHealth(ws.health_status), healthVariant(ws.health_status)));

      const tdRtIso = document.createElement("td");
      const rtWrap = document.createElement("div");
      rtWrap.className = "stack-meta";
      if (ws.runtime_kind && ws.runtime_kind !== "unknown") {
        const rtChip = document.createElement("span");
        rtChip.className = "cap-chip";
        rtChip.textContent = labelRuntime(ws.runtime_kind);
        rtWrap.appendChild(rtChip);
      }
      const isoTxt = document.createElement("span");
      isoTxt.textContent = labelIso(ws.isolation_profile);
      rtWrap.appendChild(isoTxt);
      tdRtIso.appendChild(rtWrap);

      const tdSto = document.createElement("td");
      const stoWrap = document.createElement("div");
      stoWrap.className = "stack-meta";
      if (ws.storage_backend) {
        const stoChip = document.createElement("span");
        stoChip.className = "cap-chip";
        stoChip.textContent = labelStorage(ws.storage_backend);
        stoWrap.appendChild(stoChip);
      }
      if (ws.projected_mount_mode && ws.projected_mount_mode !== "disabled") {
        const pmChip = document.createElement("span");
        pmChip.className = "cap-chip";
        pmChip.textContent = "projected:" + ws.projected_mount_mode;
        stoWrap.appendChild(pmChip);
      }
      if (stoWrap.childNodes.length === 0) {
        tdSto.className = "muted";
        tdSto.textContent = "-";
      } else {
        tdSto.appendChild(stoWrap);
      }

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
      tdSlots.title = t("slotsTip", {
        ready: ws.ready_slot_count,
        total: ws.slot_count,
        slotWord: ws.slot_count === 1 ? t("wordSlotOne") : t("wordSlotMany")
      });

      const tdEgress = document.createElement("td");
      const egWrap = document.createElement("div");
      egWrap.className = "stack-meta";
      const egTxt = document.createElement("span");
      egTxt.className = "mono-text";
      egTxt.textContent = labelNet(ws.egress_policy_alias);
      egWrap.appendChild(egTxt);
      if (Number(ws.active_exec_jobs || 0) > 0) {
        egWrap.appendChild(makeBadge(t("badgeExecShort", { n: ws.active_exec_jobs }), "warn"));
      }
      const totalBlocks = Number(ws.security_blocks || 0) + Number(ws.egress_blocked || 0);
      if (totalBlocks > 0) {
        egWrap.appendChild(makeBadge(t("badgeBlocksShort", { n: totalBlocks }), "bad"));
      }
      tdEgress.appendChild(egWrap);

      const tdIdle = document.createElement("td");
      tdIdle.className = "num mono-text";
      tdIdle.textContent = formatIdle(ws.max_idle_seconds);

      const tdGen = document.createElement("td");
      tdGen.className = "num mono-text";
      tdGen.textContent = "g" + ws.workspace_generation + " / r" + ws.revision;
      tdGen.title = t("versionTip", { g: ws.workspace_generation, r: ws.revision });

      tr.append(tdRef, tdTenant, tdState, tdHealth, tdRtIso, tdSto, tdCaps, tdSlots, tdEgress, tdIdle, tdGen);
      els.tbody.appendChild(tr);
    });
  }

  function buildInstanceListURL() {
    const params = new URLSearchParams();
    if (instAppliedFilters.runtime) params.set("runtime_kind", instAppliedFilters.runtime);
    if (instAppliedFilters.state) params.set("state", instAppliedFilters.state);
    if (instAppliedFilters.isolation) params.set("isolation_profile", instAppliedFilters.isolation);
    if (instAppliedFilters.storage) params.set("storage_backend", instAppliedFilters.storage);
    params.set("limit", "50");
    if (instCurrentCursor) params.set("cursor", instCurrentCursor);
    return "/api/v1/instances?" + params.toString();
  }

  async function refreshInstances() {
    if (!sessionReady || !els.instTbody) return;
    const reqSeq = ++instReqSeq;
    try {
      const data = await apiGet(buildInstanceListURL());
      if (!data || reqSeq !== instReqSeq) return;
      renderInstanceList(data, false);
    } catch (err) {
      if (reqSeq === instReqSeq) {
        showErrorKey("errLoadInstances", { msg: err ? err.message : "unknown error" });
      }
    }
  }

  function renderInstanceList(data, isLangRerender) {
    lastInstanceList = data;
    if (!els.instTbody) return;
    clearNode(els.instTbody);
    if (!isLangRerender) {
      instNextCursor = data.next_cursor || "";
      if (els.instFirstPageBtn) els.instFirstPageBtn.disabled = instCurrentCursor === "";
      if (els.instNextPageBtn) els.instNextPageBtn.disabled = instNextCursor === "";
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const revSuffix = (data.projection && data.projection.revision !== undefined) ? t("revTag", { r: data.projection.revision }) : "";
    if (els.instMeta) {
      els.instMeta.textContent = t("listMeta", { matched: data.total_matched || 0, showing: items.length }) + revSuffix;
    }
    if (items.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 9;
      td.className = "empty-cell";
      td.textContent = t("emptyInstances");
      tr.appendChild(td);
      els.instTbody.appendChild(tr);
      return;
    }

    items.forEach(function (inst) {
      const tr = document.createElement("tr");
      tr.className = "clickable-row" + (detailKind === "instance" && inst.instance_ref === selectedRef && !els.drawer.hidden ? " selected-row" : "");
      tr.dataset.ref = inst.instance_ref;
      tr.addEventListener("click", function (ev) {
        if (ev.target && ev.target.closest && ev.target.closest("button")) return;
        openInstanceDetail(inst.instance_ref);
      });

      const tdRef = document.createElement("td");
      const refBtn = document.createElement("button");
      refBtn.type = "button";
      refBtn.className = "ref-code ref-btn";
      refBtn.textContent = inst.instance_ref;
      refBtn.setAttribute("aria-label", t("ariaInspectInst", { ref: inst.instance_ref }));
      refBtn.addEventListener("click", function () { openInstanceDetail(inst.instance_ref); });
      tdRef.appendChild(refBtn);
      if (inst.cluster_alias) {
        const chip = document.createElement("span");
        chip.className = "cap-chip";
        chip.textContent = inst.cluster_alias;
        tdRef.appendChild(document.createTextNode(" "));
        tdRef.appendChild(chip);
      }

      const tdRt = document.createElement("td");
      const rtWrap = document.createElement("div");
      rtWrap.className = "stack-meta";
      const rtChip = document.createElement("span");
      rtChip.className = "cap-chip";
      rtChip.textContent = labelRuntime(inst.runtime_kind);
      const isoTxt = document.createElement("span");
      isoTxt.textContent = labelIso(inst.isolation_profile);
      rtWrap.append(rtChip, isoTxt);
      tdRt.appendChild(rtWrap);

      const tdWork = document.createElement("td");
      const wChip = document.createElement("span");
      wChip.className = "cap-chip";
      wChip.textContent = inst.workload_type || "-";
      tdWork.appendChild(wChip);

      const tdState = document.createElement("td");
      const stVar = inst.state === "running" ? "ok" : (inst.state === "failed" || inst.anomaly ? "bad" : (inst.state === "creating" || inst.state === "removing" ? "warn" : "muted"));
      tdState.appendChild(makeBadge(labelInstState(inst.state), stVar));

      const tdHealth = document.createElement("td");
      tdHealth.appendChild(makeBadge(labelHealth(inst.health_status), healthVariant(inst.health_status)));

      const tdSto = document.createElement("td");
      tdSto.textContent = labelStorage(inst.storage_backend);

      const tdProjected = document.createElement("td");
      tdProjected.textContent = labelProjectedMountMode(inst.projected_mount_mode);

      const tdAct = document.createElement("td");
      const actWrap = document.createElement("div");
      actWrap.className = "stack-meta";
      if (Number(inst.active_exec_jobs || 0) > 0) {
        actWrap.appendChild(makeBadge(t("badgeExecShort", { n: inst.active_exec_jobs }), "warn"));
      }
      if (Number(inst.security_blocks || 0) > 0) {
        actWrap.appendChild(makeBadge(t("badgeBlocksShort", { n: inst.security_blocks }), "bad"));
      }
      if (actWrap.childNodes.length === 0) {
        tdAct.className = "muted";
        tdAct.textContent = "-";
      } else {
        tdAct.appendChild(actWrap);
      }

      const tdUp = document.createElement("td");
      tdUp.className = "num mono-text";
      tdUp.textContent = inst.uptime_seconds > 0 ? formatIdle(inst.uptime_seconds) : "-";

      tr.append(tdRef, tdRt, tdWork, tdState, tdHealth, tdSto, tdProjected, tdAct, tdUp);
      els.instTbody.appendChild(tr);
    });
  }

  async function refreshRuntimes() {
    if (!sessionReady || !els.runtimesGrid) return;
    const reqSeq = ++rtReqSeq;
    try {
      const data = await apiGet("/api/v1/runtimes");
      if (!data || reqSeq !== rtReqSeq) return;
      renderRuntimes(data);
    } catch (err) {
      if (reqSeq === rtReqSeq) {
        showErrorKey("errLoadRuntimes", { msg: err ? err.message : "unknown error" });
      }
    }
  }

  function renderRuntimes(data) {
    lastRuntimes = data;
    if (!els.runtimesGrid || !els.catalogTbody) return;
    clearNode(els.runtimesGrid);
    const runtimes = Array.isArray(data.runtimes) ? data.runtimes : [];
    if (els.rtMeta) {
      els.rtMeta.textContent = t("rtMetaCount", { n: runtimes.length });
    }
    if (runtimes.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = t("rtEmpty");
      els.runtimesGrid.appendChild(p);
    } else {
      runtimes.forEach(function (rt) {
        const card = document.createElement("article");
        card.className = "runtime-card";
        const head = document.createElement("div");
        head.className = "runtime-card-head";
        const title = document.createElement("div");
        title.className = "runtime-card-title";
        const name = document.createElement("span");
        name.textContent = labelRuntime(rt.runtime_kind);
        title.appendChild(name);
        if (rt.cluster_alias) {
          const cChip = document.createElement("span");
          cChip.className = "cap-chip";
          cChip.textContent = rt.cluster_alias;
          title.appendChild(cChip);
        }
        head.append(title, makeBadge(rt.healthy ? labelHealth("healthy") : labelHealth("degraded"), rt.healthy ? "ok" : "bad"));

        const meta = document.createElement("div");
        meta.className = "runtime-card-meta";
        const isoBadge = document.createElement("span");
        isoBadge.className = "cap-chip";
        isoBadge.textContent = labelIso(rt.isolation_profile);
        const verSpan = document.createElement("span");
        verSpan.textContent = "v" + (rt.version || "unknown");
        meta.append(isoBadge, verSpan);
        if (rt.source_name) {
          const srcSpan = document.createElement("span");
          srcSpan.textContent = rt.source_name;
          meta.appendChild(srcSpan);
        }
        card.append(head, meta);

        if (Array.isArray(rt.capabilities) && rt.capabilities.length > 0) {
          const capsWrap = document.createElement("div");
          capsWrap.className = "cap-list";
          rt.capabilities.forEach(function (flag) {
            const ch = document.createElement("span");
            ch.className = "cap-chip";
            ch.textContent = flag;
            capsWrap.appendChild(ch);
          });
          card.appendChild(capsWrap);
        }
        els.runtimesGrid.appendChild(card);
      });
    }

    clearNode(els.catalogTbody);
    const cat = data.catalog;
    if (!cat || !cat.available || !Array.isArray(cat.capabilities) || cat.capabilities.length === 0) {
      if (els.catalogMeta) els.catalogMeta.textContent = "-";
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 9;
      td.className = "empty-cell";
      td.textContent = t("catEmpty");
      tr.appendChild(td);
      els.catalogTbody.appendChild(tr);
      return;
    }
    if (els.catalogMeta) {
      let metaText = t("catMeta", {
        rev: cat.revision || 0,
        builtin: cat.builtin_total || 0,
        plugin: cat.plugin_total || 0,
        enabled: cat.enabled_total || 0
      });
      if (cat.last_reload_at) {
        metaText += " · " + formatShortTime(cat.last_reload_at);
      }
      els.catalogMeta.textContent = metaText;
    }
    cat.capabilities.forEach(function (cap) {
      const tr = document.createElement("tr");
      const tdID = document.createElement("td");
      const idChip = document.createElement("span");
      idChip.className = "cap-chip";
      idChip.textContent = cap.capability_type;
      tdID.appendChild(idChip);

      const tdSrc = document.createElement("td");
      tdSrc.appendChild(makeBadge(labelCapSource(cap.source), cap.source === "builtin" ? "muted" : "ok"));

      const tdVer = document.createElement("td");
      tdVer.className = "mono-text";
      tdVer.textContent = cap.version && cap.version !== "unknown" ? ("v" + cap.version) : "-";

      const tdCat = document.createElement("td");
      tdCat.textContent = cap.category || "-";

      const tdAd = document.createElement("td");
      tdAd.className = "mono-text";
      tdAd.textContent = cap.adapter_kind || "-";

      const tdSt = document.createElement("td");
      tdSt.appendChild(makeBadge(cap.enabled ? t("catEnabled") : t("catDisabled"), cap.enabled ? "ok" : "muted"));

      const tdMount = document.createElement("td");
      tdMount.className = "mono-text";
      tdMount.textContent = cap.workspace_mount_mode || "-";

      const tdLim = document.createElement("td");
      tdLim.className = "mono-text";
      const cpuCores = cap.nano_cpus ? ((cap.nano_cpus / 1e9).toFixed(1) + "c") : "-";
      tdLim.textContent = formatBytes(cap.memory_limit_bytes || 0) + " · " + cpuCores + " · " + (cap.pids_limit || "-") + "p";

      const tdDig = document.createElement("td");
      tdDig.className = "mono-text";
      tdDig.textContent = cap.spec_digest_short || "-";

      tr.append(tdID, tdSrc, tdVer, tdCat, tdAd, tdSt, tdMount, tdLim, tdDig);
      els.catalogTbody.appendChild(tr);
    });
  }

  function highlightSelectedRow() {
    const wsRows = els.tbody ? els.tbody.querySelectorAll("tr[data-ref]") : [];
    wsRows.forEach(function (r) {
      if (detailKind === "workspace" && selectedRef && !els.drawer.hidden && r.dataset.ref === selectedRef) {
        r.classList.add("selected-row");
      } else {
        r.classList.remove("selected-row");
      }
    });
    const instRows = els.instTbody ? els.instTbody.querySelectorAll("tr[data-ref]") : [];
    instRows.forEach(function (r) {
      if (detailKind === "instance" && selectedRef && !els.drawer.hidden && r.dataset.ref === selectedRef) {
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
    if (appliedFilters.runtime) params.set("runtime_kind", appliedFilters.runtime);
    if (appliedFilters.storage) params.set("storage_backend", appliedFilters.storage);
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
    const prevRef = selectedRef;
    selectedRef = "";
    lastDetailWS = null;
    lastDetailInst = null;
    detailState = "idle";
    detailErrState = null;
    els.drawer.hidden = true;
    if (els.backdrop) els.backdrop.hidden = true;
    highlightSelectedRow();
    const target = (drawerReturnFocusEl && drawerReturnFocusEl.isConnected)
      ? drawerReturnFocusEl
      : (prevRef ? els.tbody.querySelector('tr[data-ref="' + prevRef.replace(/"/g, "") + '"] .ref-btn') : null) || els.refreshBtn;
    drawerReturnFocusEl = null;
    if (target && typeof target.focus === "function") {
      try { target.focus(); } catch (_ignored) {}
    }
  }

  // Per-modal lifecycle manager: guarantees clean disposal of Blob URLs, WS
  // connections, timers, video elements, and late async promises (M9, L5, R4).
  function registerModalDisposer(fn) {
    modalDisposers.push(fn);
  }

  function disposeModal() {
    modalSeq++;
    modalLangUpdater = null;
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
    let restoreTarget = (previousFocusEl && previousFocusEl.isConnected) ? previousFocusEl : null;
    if (!restoreTarget) {
      restoreTarget = (!els.drawer.hidden && els.closeDrawerBtn) ? els.closeDrawerBtn : els.refreshBtn;
    }
    if (restoreTarget && typeof restoreTarget.focus === "function") {
      try { restoreTarget.focus(); } catch (_ignored) {}
    }
    previousFocusEl = null;
  }

  function openModal(eyebrowKey, title) {
    disposeModal();
    previousFocusEl = document.activeElement;
    modalAbort = (typeof AbortController !== "undefined") ? new AbortController() : null;
    const mySeq = modalSeq;
    const mySignal = modalAbort ? modalAbort.signal : undefined;
    clearNode(els.modalBody);
    els.modalEyebrow.textContent = t(eyebrowKey);
    els.modalTitle.textContent = title;
    modalLangUpdater = function () {
      els.modalEyebrow.textContent = t(eyebrowKey);
    };
    els.modalBackdrop.hidden = false;
    els.modal.hidden = false;
    return {
      seq: mySeq,
      signal: mySignal,
      isCurrent: function () { return mySeq === modalSeq && !els.modal.hidden; },
      onLang: function (fn) {
        modalLangUpdater = function () {
          els.modalEyebrow.textContent = t(eyebrowKey);
          fn();
        };
      }
    };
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
    const ctx = openModal("modalOpsEyebrow", cfg.title);
    const info = document.createElement("div");
    info.className = "alert alert-warn";
    info.textContent = cfg.warning;
    els.modalBody.appendChild(info);

    const form = document.createElement("form");
    form.className = "modal-form";

    const reasonInput = appendTextField(form, t("auditReasonLabel"), t("opsReasonPlaceholder"), true);
    reasonInput.minLength = 8;
    reasonInput.maxLength = 256;

    let confirmInput = null;
    if (cfg.requireConfirmRef) {
      confirmInput = appendTextField(form, t("opsConfirmLabel", { ref: cfg.requireConfirmRef }), cfg.requireConfirmRef, true);
    }

    const errBox = document.createElement("div");
    errBox.className = "alert alert-destructive";
    errBox.hidden = true;
    form.appendChild(errBox);
    let opsErrState = null;

    const footer = document.createElement("div");
    footer.className = "modal-footer";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "btn";
    cancelBtn.textContent = t("btnCancel");
    cancelBtn.addEventListener("click", closeModal);

    const submitBtn = document.createElement("button");
    submitBtn.type = "submit";
    submitBtn.className = cfg.destructive ? "btn btn-destructive" : "btn btn-primary";
    submitBtn.textContent = cfg.submitLabel;
    footer.append(cancelBtn, submitBtn);
    form.appendChild(footer);

    ctx.onLang(function () {
      if (cfg.titleFn) els.modalTitle.textContent = cfg.titleFn();
      if (cfg.warningFn) info.textContent = cfg.warningFn();
      reasonInput.previousSibling.textContent = t("auditReasonLabel");
      reasonInput.placeholder = t("opsReasonPlaceholder");
      if (confirmInput) {
        confirmInput.previousSibling.textContent = t("opsConfirmLabel", { ref: cfg.requireConfirmRef });
      }
      cancelBtn.textContent = t("btnCancel");
      if (cfg.submitLabelFn) submitBtn.textContent = cfg.submitLabelFn();
      if (opsErrState && !errBox.hidden && opsErrState.key) {
        errBox.textContent = t(opsErrState.key, opsErrState.vars);
      }
    });

    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      opsErrState = null;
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
        showSuccessKey("opsDoneMsg", { act: res.action || cfg.title, id: res.op_id || "-" });
        if (cfg.closeDetailOnSuccess) {
          closeDetail();
        }
        refreshAll();
        if (activeTab === "operations") refreshOperations();
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        if (err && err.message) {
          opsErrState = { key: "errOpFailedMsg", vars: { msg: err.message } };
          errBox.textContent = t("errOpFailedMsg", { msg: err.message });
        } else {
          opsErrState = { key: "errOpFailed" };
          errBox.textContent = t("errOpFailed");
        }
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
    const ctx = openModal("modalFrameEyebrow", sl.capability_type + " · " + sl.slot_ref);
    let localBlobURL = "";
    let lastFrameInfo = null;
    registerModalDisposer(function () {
      if (localBlobURL) {
        URL.revokeObjectURL(localBlobURL);
        localBlobURL = "";
      }
    });

    const notice = document.createElement("div");
    notice.className = "alert alert-warn";
    notice.textContent = t("frameNotice");
    els.modalBody.appendChild(notice);

    const form = document.createElement("form");
    form.className = "modal-form";

    const reasonInput = appendTextField(form, t("auditReasonLabel"), t("frameReasonPlaceholder"), true);
    reasonInput.minLength = 8;
    reasonInput.maxLength = 256;
    let ticketInput = null;
    if (caps.frame_preview && caps.frame_preview.require_breakglass_ticket) {
      ticketInput = appendTextField(form, t("ticketLabel"), t("ticketPlaceholder"), true);
    }

    const errBox = document.createElement("div");
    errBox.className = "alert alert-destructive";
    errBox.hidden = true;
    form.appendChild(errBox);
    let frameErrState = null;

    const previewBox = document.createElement("div");
    previewBox.className = "frame-preview-box";
    previewBox.hidden = true;
    const img = document.createElement("img");
    img.className = "frame-preview-img";
    img.alt = t("modalFrameEyebrow");
    const meta = document.createElement("p");
    meta.className = "muted";
    previewBox.append(img, meta);

    const footer = document.createElement("div");
    footer.className = "modal-footer";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn";
    closeBtn.textContent = t("btnClose");
    closeBtn.addEventListener("click", closeModal);
    const capBtn = document.createElement("button");
    capBtn.type = "submit";
    capBtn.className = "btn btn-primary";
    capBtn.textContent = t("btnCaptureFrame");
    footer.append(closeBtn, capBtn);
    form.appendChild(footer);

    ctx.onLang(function () {
      notice.textContent = t("frameNotice");
      reasonInput.previousSibling.textContent = t("auditReasonLabel");
      reasonInput.placeholder = t("frameReasonPlaceholder");
      if (ticketInput) {
        ticketInput.previousSibling.textContent = t("ticketLabel");
        ticketInput.placeholder = t("ticketPlaceholder");
      }
      img.alt = t("modalFrameEyebrow");
      if (lastFrameInfo) meta.textContent = t("frameCapturedMeta", lastFrameInfo);
      if (frameErrState && !errBox.hidden && frameErrState.key) {
        errBox.textContent = t(frameErrState.key, frameErrState.vars);
      }
      closeBtn.textContent = t("btnClose");
      capBtn.textContent = t("btnCaptureFrame");
    });

    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      frameErrState = null;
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
        lastFrameInfo = { w: w, h: h, surf: surf, size: formatBytes(blob.size) };
        meta.textContent = t("frameCapturedMeta", lastFrameInfo);
        previewBox.hidden = false;
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        if (err && err.message) {
          frameErrState = { key: "errFrameFailedMsg", vars: { msg: err.message } };
          errBox.textContent = t("errFrameFailedMsg", { msg: err.message });
        } else {
          frameErrState = { key: "errFrameFailed" };
          errBox.textContent = t("errFrameFailed");
        }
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
    const ctx = openModal("modalLiveEyebrow", sl.capability_type + " · " + sl.slot_ref);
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
    notice.textContent = t("liveNotice");
    els.modalBody.appendChild(notice);

    const form = document.createElement("form");
    form.className = "modal-form";

    const supported = (caps.live && Array.isArray(caps.live.supported_protocols)) ? caps.live.supported_protocols : [];
    const protoLabel = document.createElement("label");
    protoLabel.className = "modal-field";
    const protoText = document.createElement("span");
    protoText.textContent = t("protoLabel");
    const protoSel = document.createElement("select");
    protoSel.className = "control";
    const optAuto = document.createElement("option");
    optAuto.value = "auto";
    optAuto.textContent = t("protoAuto");
    protoSel.appendChild(optAuto);
    if (supported.indexOf("product-terminal.v1") !== -1) {
      const optTerm = document.createElement("option");
      optTerm.value = "product-terminal.v1";
      optTerm.textContent = t("protoTerm");
      protoSel.appendChild(optTerm);
    }
    if (supported.indexOf("product-rfb.v1") !== -1) {
      const optRFB = document.createElement("option");
      optRFB.value = "product-rfb.v1";
      optRFB.textContent = t("protoRFB");
      protoSel.appendChild(optRFB);
    }
    protoLabel.append(protoText, protoSel);
    form.appendChild(protoLabel);

    let modeSel = null;
    if (caps.live && caps.live.takeover_authorized) {
      const modeLabel = document.createElement("label");
      modeLabel.className = "modal-field";
      const modeText = document.createElement("span");
      modeText.textContent = t("accessModeLabel");
      modeSel = document.createElement("select");
      modeSel.className = "control";
      const optView = document.createElement("option");
      optView.value = "view";
      optView.textContent = t("modeViewOpt");
      const optCtrl = document.createElement("option");
      optCtrl.value = "control";
      optCtrl.textContent = t("modeCtrlOpt");
      modeSel.append(optView, optCtrl);
      modeLabel.append(modeText, modeSel);
      form.appendChild(modeLabel);
    }

    const reasonInput = appendTextField(form, t("auditReasonLabel"), t("liveReasonPlaceholder"), true);
    reasonInput.minLength = 8;
    reasonInput.maxLength = 256;
    let ticketInput = null;
    if (caps.live && caps.live.require_breakglass_ticket) {
      ticketInput = appendTextField(form, t("ticketLabel"), t("ticketPlaceholder"), true);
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
    takeoverBtn.textContent = t("btnTakeControl");
    takeoverBtn.hidden = true;
    const resyncBtn = document.createElement("button");
    resyncBtn.type = "button";
    resyncBtn.className = "btn btn-sm";
    resyncBtn.textContent = t("btnResync");
    resyncBtn.hidden = true;
    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "btn btn-destructive btn-sm";
    revokeBtn.textContent = t("btnDisconnectRevoke");
    statusRow.append(modeBadgeWrap, takeoverBtn, resyncBtn, revokeBtn);

    const rfbStage = document.createElement("div");
    rfbStage.className = "rfb-stage";
    rfbStage.hidden = true;
    const rfbCanvas = document.createElement("canvas");
    rfbCanvas.className = "rfb-canvas";
    rfbCanvas.tabIndex = 0;
    rfbCanvas.setAttribute("aria-label", t("ariaRfbCanvas"));
    const rfbCaption = document.createElement("div");
    rfbCaption.className = "rfb-caption";
    const rfbStatusText = document.createElement("span");
    let rfbStatusState = { key: "liveRfbWait" };
    let liveErrState = null;
    function setRfbStatus(key, vars, raw) {
      rfbStatusState = key ? { key: key, vars: vars } : { raw: raw };
      rfbStatusText.textContent = key ? t(key, vars) : String(raw || "");
    }
    function setLiveErr(key, vars, raw) {
      liveErrState = key ? { key: key, vars: vars } : { raw: raw };
      errBox.textContent = key ? t(key, vars) : String(raw || "");
      errBox.hidden = false;
    }
    setRfbStatus("liveRfbWait");
    const rfbHintText = document.createElement("span");
    rfbHintText.textContent = t("liveRfbReadOnly");
    rfbCaption.append(rfbStatusText, rfbHintText);
    rfbStage.append(rfbCanvas, rfbCaption);

    const termOut = document.createElement("pre");
    termOut.className = "terminal-box";
    const termRow = document.createElement("div");
    termRow.className = "terminal-input-row";
    const termInput = document.createElement("input");
    termInput.className = "control";
    termInput.type = "text";
    termInput.placeholder = t("liveTermPlaceholder");
    const termSendBtn = document.createElement("button");
    termSendBtn.type = "button";
    termSendBtn.className = "btn btn-primary";
    termSendBtn.textContent = t("btnSend");
    termRow.append(termInput, termSendBtn);
    liveStage.append(statusRow, rfbStage, termOut, termRow);

    const footer = document.createElement("div");
    footer.className = "modal-footer";
    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "btn";
    closeBtn.textContent = t("btnClose");
    closeBtn.addEventListener("click", closeModal);
    const openBtn = document.createElement("button");
    openBtn.type = "submit";
    openBtn.className = "btn btn-primary";
    openBtn.textContent = t("btnOpenLive");
    footer.append(closeBtn, openBtn);
    form.appendChild(footer);

    const utf8Enc = new TextEncoder();
    const utf8Dec = new TextDecoder();

    function syncLiveModeUI(sess) {
      clearNode(modeBadgeWrap);
      const isCtrl = sess.access_mode === "control";
      const label = isCtrl ? t("liveModeCtrl") : t("liveModeView");
      modeBadgeWrap.appendChild(makeBadge(label, isCtrl ? "warn" : "ok"));
      // H8: Only show dynamic /mode toggle when protocol supports it (product-rfb.v1).
      takeoverBtn.hidden = !(sess.supports_dynamic_mode && caps.live && caps.live.takeover_authorized);
      takeoverBtn.textContent = isCtrl ? t("btnReleaseView") : t("btnTakeControl");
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
        rfbHintText.textContent = isCtrl ? t("liveRfbCtrlHint") : t("liveRfbReadOnly");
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

    ctx.onLang(function () {
      notice.textContent = t("liveNotice");
      protoText.textContent = t("protoLabel");
      optAuto.textContent = t("protoAuto");
      Array.prototype.forEach.call(protoSel.options, function (opt) {
        if (opt.value === "product-terminal.v1") opt.textContent = t("protoTerm");
        if (opt.value === "product-rfb.v1") opt.textContent = t("protoRFB");
      });
      if (modeSel) {
        modeSel.previousSibling.textContent = t("accessModeLabel");
        Array.prototype.forEach.call(modeSel.options, function (opt) {
          if (opt.value === "view") opt.textContent = t("modeViewOpt");
          if (opt.value === "control") opt.textContent = t("modeCtrlOpt");
        });
      }
      reasonInput.previousSibling.textContent = t("auditReasonLabel");
      reasonInput.placeholder = t("liveReasonPlaceholder");
      if (ticketInput) {
        ticketInput.previousSibling.textContent = t("ticketLabel");
        ticketInput.placeholder = t("ticketPlaceholder");
      }
      rfbCanvas.setAttribute("aria-label", t("ariaRfbCanvas"));
      if (rfbStatusState && rfbStatusState.key) {
        rfbStatusText.textContent = t(rfbStatusState.key, rfbStatusState.vars);
      }
      if (liveErrState && !errBox.hidden && liveErrState.key) {
        errBox.textContent = t(liveErrState.key, liveErrState.vars);
      }
      resyncBtn.textContent = t("btnResync");
      revokeBtn.textContent = t("btnDisconnectRevoke");
      termInput.placeholder = t("liveTermPlaceholder");
      termSendBtn.textContent = t("btnSend");
      closeBtn.textContent = t("btnClose");
      openBtn.textContent = t("btnOpenLive");
      if (localSess) syncLiveModeUI(localSess);
      else rfbHintText.textContent = t("liveRfbReadOnly");
    });

    takeoverBtn.addEventListener("click", async function () {
      if (!localSess) return;
      liveErrState = null;
      errBox.hidden = true;
      const targetMode = localSess.access_mode === "control" ? "view" : "control";
      takeoverBtn.disabled = true;
      try {
        const body = {
          access_mode: targetMode,
          reason: reasonInput.value.trim() || "Operator mode switch"
        };
        // M-08 / M2: Only send a fresh single-use break-glass ticket when elevating
        // to control, and clear the input immediately before dispatch so it can never be replayed.
        if (targetMode === "control" && ticketInput) {
          const tk = ticketInput.value.trim();
          ticketInput.value = "";
          if (tk) {
            body.ticket_id = tk;
          }
        }
        const res = await apiMutate("POST", "/api/v1/live-sessions/" + encodeURIComponent(localSess.session_id) + "/mode", body, ctx.signal);
        if (!res || !ctx.isCurrent()) return;
        localSess.access_mode = res.access_mode;
        localSess.control_fence = res.control_fence;
        syncLiveModeUI(localSess);
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        if (err && err.message) setLiveErr("errModeSwitchMsg", { msg: err.message });
        else setLiveErr("errModeSwitch");
      } finally {
        if (ctx.isCurrent()) takeoverBtn.disabled = false;
      }
    });

    revokeBtn.addEventListener("click", async function () {
      if (!localSess) {
        closeModal();
        return;
      }
      liveErrState = null;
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
        showSuccessKey("liveRevokedMsg");
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        setLiveErr("errRevokeLive", { msg: err ? err.message : "unknown error" });
      } finally {
        if (ctx.isCurrent()) revokeBtn.disabled = false;
      }
    });

    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      liveErrState = null;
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
        syncLiveModeUI(sess);
        liveStage.hidden = false;
        termOut.textContent = t("liveConnecting", { sid: sess.session_id, proto: sess.protocol_profile });

        const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
        const wsURL = wsProto + "//" + window.location.host + sess.websocket_path;
        // H2 / H8: Send protocol + single-use Fleet subprotocol (raw Local Live ticket stays server-side).
        const wsConn = new WebSocket(wsURL, [sess.protocol_profile, sess.connect_subprotocol]);
        wsConn.binaryType = "arraybuffer";
        localWS = wsConn;
        if (sess.protocol_profile === "product-rfb.v1" && window.FleetRFB) {
          setRfbStatus("liveRfbConnecting");
          localRFB = window.FleetRFB.createClient({
            ws: wsConn,
            canvas: rfbCanvas,
            controlEnabled: sess.access_mode === "control",
            onStatus: function (msg) {
              if (!ctx.isCurrent()) return;
              const m = typeof msg === "string" ? msg.match(/\((\d+)x(\d+)\)/) : null;
              if (m && msg.indexOf("Desktop resized") === 0) {
                setRfbStatus("liveRfbResized", { w: m[1], h: m[2] });
              } else if (m && msg.indexOf("RFB 3.8 connected") === 0) {
                setRfbStatus("liveRfbReady", { w: m[1], h: m[2] });
              } else {
                setRfbStatus(null, null, msg);
              }
            },
            onReady: function (info) {
              if (!ctx.isCurrent()) return;
              setRfbStatus("liveRfbReady", { w: info.width, h: info.height });
              if (localSess && localSess.access_mode === "control") {
                rfbCanvas.focus();
              }
            },
            onError: function (msg) {
              if (!ctx.isCurrent()) return;
              if (msg) setLiveErr("liveRfbErrMsg", { msg: msg });
              else setLiveErr("liveRfbErr");
            }
          });
        }
        wsConn.addEventListener("open", function () {
          if (!ctx.isCurrent()) {
            wsConn.close();
            return;
          }
          if (sess.protocol_profile === "product-rfb.v1") {
            setRfbStatus("liveRfbHandshake");
          } else {
            termOut.textContent += t("liveConnected", { proto: sess.protocol_profile });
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
            setRfbStatus("liveRfbClosed", { code: clEv.code });
            localRFB.destroy();
            localRFB = null;
          } else {
            termOut.textContent += t("liveClosed", { code: clEv.code });
          }
        });
        wsConn.addEventListener("error", function () {
          if (!ctx.isCurrent()) return;
          if (localRFB) {
            setRfbStatus("liveRfbErr");
          } else {
            termOut.textContent += t("liveTransportErr");
          }
        });
      } catch (err) {
        if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
        if (err && err.message) setLiveErr("errOpenLiveMsg", { msg: err.message });
        else setLiveErr("errOpenLive");
        openBtn.disabled = false;
      }
    });

    els.modalBody.append(form, liveStage);
    reasonInput.focus();
  }

  // --- Phase 2B: Seekable WebM Recording & Audited Playback Modal (H4, M10, L5) ---

  function openRecordingsModal(ws, sl) {
    const ctx = openModal("modalRecEyebrow", sl.capability_type + " · " + sl.slot_ref);
    let pollFinalizeTimer = null;
    let recListSeq = 0;
    let remainingFinalizePolls = 0;
    let lastRecItems = null;
    let recListLoading = false;
    let recErrState = null;

    const errBox = document.createElement("div");
    errBox.className = "alert alert-destructive";
    errBox.hidden = true;
    els.modalBody.appendChild(errBox);

    function setRecErr(source, key, vars, raw) {
      recErrState = key ? { source: source, key: key, vars: vars } : { source: source, raw: raw };
      errBox.textContent = key ? t(key, vars) : String(raw || "");
      errBox.hidden = false;
    }

    function clearRecErr(source) {
      if (!source || (recErrState && recErrState.source === source)) {
        recErrState = null;
        errBox.textContent = "";
        errBox.hidden = true;
      }
    }

    // Shared audited reason / Break-Glass ticket form used by Play, Start, and Finalize (H4, M10).
    const authForm = document.createElement("form");
    authForm.className = "modal-form";
    const reasonInput = appendTextField(authForm, t("auditReasonLabel"), t("recReasonPlaceholder"), true);
    reasonInput.minLength = 8;
    reasonInput.maxLength = 256;
    let ticketInput = null;
    if (caps.playback && caps.playback.require_breakglass_ticket) {
      ticketInput = appendTextField(authForm, t("ticketLabel"), t("ticketPlaceholder"), true);
    }
    let startBtn = null;
    if (caps.playback && caps.playback.control_authorized) {
      startBtn = document.createElement("button");
      startBtn.type = "submit";
      startBtn.className = "btn btn-primary btn-sm";
      startBtn.textContent = t("btnStartRec");
      authForm.appendChild(startBtn);
      authForm.addEventListener("submit", async function (ev) {
        ev.preventDefault();
        recErrState = null;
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
          if (err && err.message) setRecErr("action", "errStartRecMsg", { msg: err.message });
          else setRecErr("action", "errStartRec");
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
      setRecErr("action", "errVideoExpired");
    });
    const videoMeta = document.createElement("p");
    videoMeta.className = "muted";
    videoWrap.append(video, videoMeta);
    els.modalBody.appendChild(videoWrap);

    registerModalDisposer(function () {
      remainingFinalizePolls = 0;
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
    let lastPlayMeta = null;

    function scheduleFinalizePoll(remaining) {
      if (pollFinalizeTimer !== null) {
        clearTimeout(pollFinalizeTimer);
        pollFinalizeTimer = null;
      }
      remainingFinalizePolls = remaining;
      if (remainingFinalizePolls <= 0 || !ctx.isCurrent()) return;
      pollFinalizeTimer = setTimeout(function () {
        pollFinalizeTimer = null;
        if (!ctx.isCurrent()) return;
        loadList();
      }, 1000);
    }

    function renderRecItems(items) {
      clearNode(listWrap);
      if (!items || items.length === 0) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = t("noRecs");
        listWrap.appendChild(empty);
        return false;
      }
      let hasFinalizing = false;
      items.forEach(function (rec) {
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
        top.append(code, makeBadge(labelRecState(rec.state), rec.playable ? "ok" : (rec.state === "failed" ? "bad" : "warn")));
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
          playBtn.textContent = t("btnAuthPlay");
          playBtn.addEventListener("click", async function () {
            recErrState = null;
            errBox.hidden = true;
            const reasonVal = reasonInput.value.trim();
            if (reasonVal.length < 8) {
              setRecErr("action", "recNeedReason");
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
              lastPlayMeta = { ref: rec.recording_ref, exp: formatShortTime(grant.expires_at) };
              videoMeta.textContent = t("recPlayMeta", lastPlayMeta);
              videoWrap.hidden = false;
              video.play().catch(function () {});
            } catch (err) {
              if (!ctx.isCurrent() || reqSeq !== playSeq || (err && err.name === "AbortError")) return;
              if (err && err.message) setRecErr("action", "errPlayAuthMsg", { msg: err.message });
              else setRecErr("action", "errPlayAuth");
            } finally {
              if (ctx.isCurrent()) playBtn.disabled = false;
            }
          });
          actions.appendChild(playBtn);
        } else if (caps.playback && caps.playback.control_authorized && (rec.state === "recording" || rec.state === "starting")) {
          const finBtn = document.createElement("button");
          finBtn.type = "button";
          finBtn.className = "btn btn-amber btn-sm";
          finBtn.textContent = t("btnFinalize");
          finBtn.addEventListener("click", async function () {
            recErrState = null;
            errBox.hidden = true;
            const reasonVal = reasonInput.value.trim();
            if (reasonVal.length < 8) {
              setRecErr("action", "recNeedReason");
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
              if (res.accepted_async) {
                remainingFinalizePolls = 15;
              }
              await loadList();
            } catch (err) {
              if (!ctx.isCurrent() || (err && err.name === "AbortError")) return;
              if (err && err.message) setRecErr("action", "errFinalizeRecMsg", { msg: err.message });
              else setRecErr("action", "errFinalizeRec");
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
    }

    ctx.onLang(function () {
      reasonInput.previousSibling.textContent = t("auditReasonLabel");
      reasonInput.placeholder = t("recReasonPlaceholder");
      if (ticketInput) {
        ticketInput.previousSibling.textContent = t("ticketLabel");
        ticketInput.placeholder = t("ticketPlaceholder");
      }
      if (startBtn) startBtn.textContent = t("btnStartRec");
      if (lastPlayMeta) videoMeta.textContent = t("recPlayMeta", lastPlayMeta);
      if (recErrState && !errBox.hidden && recErrState.key) {
        errBox.textContent = t(recErrState.key, recErrState.vars);
      }
      if (recListLoading) {
        clearNode(listWrap);
        const loading = document.createElement("p");
        loading.className = "muted";
        loading.textContent = t("loadingRecs");
        listWrap.appendChild(loading);
      } else if (lastRecItems !== null) {
        renderRecItems(lastRecItems);
      }
    });

    async function loadList() {
      const myListSeq = ++recListSeq;
      recListLoading = true;
      clearNode(listWrap);
      const loading = document.createElement("p");
      loading.className = "muted";
      loading.textContent = t("loadingRecs");
      listWrap.appendChild(loading);
      try {
        const data = await apiGet("/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/recordings", ctx.signal);
        if (!data || !ctx.isCurrent() || myListSeq !== recListSeq) return "stale";
        recListLoading = false;
        clearRecErr("list");
        lastRecItems = data.items || [];
        const hasFinalizing = renderRecItems(lastRecItems);
        if (hasFinalizing && remainingFinalizePolls > 0) {
          scheduleFinalizePoll(remainingFinalizePolls - 1);
        } else {
          remainingFinalizePolls = 0;
        }
        return hasFinalizing ? "finalizing" : "done";
      } catch (err) {
        if (!ctx.isCurrent() || myListSeq !== recListSeq || (err && err.name === "AbortError")) return "stale";
        recListLoading = false;
        lastRecItems = null;
        clearNode(listWrap);
        if (err && err.message) setRecErr("list", "errLoadRecsMsg", { msg: err.message });
        else setRecErr("list", "errLoadRecs");
        if (remainingFinalizePolls > 0) {
          scheduleFinalizePoll(remainingFinalizePolls - 1);
        }
        return "error";
      }
    }

    loadList();
    reasonInput.focus();
  }

  function buildResourceMeters(res) {
    if (!res || !res.available) return null;
    const box = document.createElement("div");
    box.className = "meter-group";

    const addMeter = function (label, valText, pct) {
      const clamped = Math.max(0, Math.min(100, Number(pct || 0)));
      const row = document.createElement("div");
      row.className = "meter-row";
      const head = document.createElement("div");
      head.className = "meter-head";
      const lSpan = document.createElement("span");
      lSpan.textContent = label;
      const vSpan = document.createElement("span");
      vSpan.className = "meter-val";
      vSpan.textContent = valText;
      head.append(lSpan, vSpan);
      const track = document.createElement("div");
      track.className = "meter-track";
      const fill = document.createElement("div");
      fill.className = "meter-fill" + (clamped >= 90 ? " meter-fill-bad" : (clamped >= 75 ? " meter-fill-warn" : ""));
      fill.style.width = clamped.toFixed(1) + "%";
      track.appendChild(fill);
      row.append(head, track);
      box.appendChild(row);
    };

    const cpuPct = Number(res.cpu_percent || 0);
    const cpuLimText = res.nano_cpus_limit ? (" / " + (res.nano_cpus_limit / 1e9).toFixed(1) + "c") : "";
    addMeter(t("meterCPU"), cpuPct.toFixed(1) + "%" + cpuLimText, cpuPct);

    if (res.memory_limit_bytes > 0 || res.memory_used_bytes > 0) {
      const memPct = res.memory_limit_bytes > 0 ? (res.memory_used_bytes / res.memory_limit_bytes) * 100 : 0;
      addMeter(t("meterMem"), formatBytes(res.memory_used_bytes || 0) + " / " + formatBytes(res.memory_limit_bytes || 0), memPct);
    }

    if (res.pids_limit > 0 || res.pids_used > 0) {
      const pidPct = res.pids_limit > 0 ? (res.pids_used / res.pids_limit) * 100 : 0;
      addMeter(t("meterPIDs"), String(res.pids_used || 0) + " / " + String(res.pids_limit || "-"), pidPct);
    }
    return box;
  }

  function appendProjectedMountSubcard(parent, pm) {
    if (!pm) return;
    const card = document.createElement("div");
    card.className = "drawer-subcard";
    const head = document.createElement("div");
    head.className = "drawer-subcard-head";
    const title = document.createElement("span");
    title.textContent = t("secProjectedMount");
    head.append(title, makeBadge(labelProjectedMountMode(pm.mount_mode), pm.mount_mode === "disabled" ? "muted" : "ok"));
    card.appendChild(head);

    const grid = document.createElement("div");
    grid.className = "mini-stats-grid";
    addSlotAttr(grid, t("lblProjectedTmpfs"), pm.tmpfs_bytes ? formatBytes(pm.tmpfs_bytes) : "-");
    addSlotAttr(grid, t("lblProjectedFiles"), String(pm.file_count || 0) + " · " + (pm.read_only ? t("bool_true") : t("bool_false")));
    if (pm.last_sync_at) {
      addSlotAttr(grid, t("lblLastSync"), formatShortTime(pm.last_sync_at));
    }
    card.appendChild(grid);
    parent.appendChild(card);
  }

  function appendFileSecuritySubcard(parent, fs) {
    if (!fs) return;
    const blocks = Number(fs.symlink_blocked || 0) +
      Number(fs.path_traversal_blocked || 0) +
      Number(fs.permission_denied || 0) +
      Number(fs.size_limit_blocked || 0) +
      Number(fs.archive_rejected || 0);
    const card = document.createElement("div");
    card.className = "drawer-subcard";
    const head = document.createElement("div");
    head.className = "drawer-subcard-head";
    const title = document.createElement("span");
    title.textContent = t("secFileSecurity");
    head.append(title, makeBadge(t("badgeBlocksShort", { n: blocks }), blocks > 0 ? "bad" : "ok"));
    card.appendChild(head);

    const grid = document.createElement("div");
    grid.className = "mini-stats-grid";
    addSlotAttr(grid, t("lblFileOps"), (fs.read_ops || 0) + " / " + (fs.write_ops || 0) + " / " + (fs.delete_ops || 0));
    addSlotAttr(grid, t("lblArchiveOps"), (fs.archive_pack_ops || 0) + " / " + (fs.archive_extract_ops || 0));
    addSlotAttr(grid, t("lblTransferBytes"), formatBytes(fs.bytes_rx || 0) + " / " + formatBytes(fs.bytes_tx || 0));
    addSlotAttr(grid, t("lblSecBlocks"), (fs.symlink_blocked || 0) + " / " + (fs.path_traversal_blocked || 0) + " / " + (fs.permission_denied || 0) + " / " + (fs.size_limit_blocked || 0) + " / " + (fs.archive_rejected || 0));
    card.appendChild(grid);
    parent.appendChild(card);
  }

  function appendExecJobsTable(parent, jobs) {
    if (!Array.isArray(jobs) || jobs.length === 0) return;
    const h3 = document.createElement("div");
    h3.className = "detail-section-title";
    const lbl = document.createElement("span");
    lbl.textContent = t("secExecJobs");
    const cnt = document.createElement("span");
    cnt.className = "pill pill-mono";
    cnt.textContent = String(jobs.length);
    h3.append(lbl, cnt);
    parent.appendChild(h3);

    const wrap = document.createElement("div");
    wrap.className = "mini-table-wrap";
    const tbl = document.createElement("table");
    tbl.className = "mini-table";
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    [t("lblJobRef"), t("lblJobSlot"), t("lblJobState"), t("lblJobExit"), t("lblJobOut"), t("lblJobDur")].forEach(function (col) {
      const th = document.createElement("th");
      th.textContent = col;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    const tbody = document.createElement("tbody");
    jobs.slice(0, 8).forEach(function (j) {
      const tr = document.createElement("tr");
      const tdRef = document.createElement("td");
      tdRef.textContent = j.job_ref;
      const tdCap = document.createElement("td");
      tdCap.textContent = j.capability_type || "-";
      const tdSt = document.createElement("td");
      tdSt.appendChild(makeBadge(labelJobState(j.state), jobStateVariant(j.state)));
      const tdEx = document.createElement("td");
      tdEx.textContent = (j.exit_code !== undefined && j.exit_code !== null) ? String(j.exit_code) : "-";
      const tdOut = document.createElement("td");
      tdOut.textContent = formatBytes(j.output_bytes || 0);
      const tdDur = document.createElement("td");
      tdDur.textContent = j.duration_ms ? formatDurationMS(j.duration_ms) : "-";
      tr.append(tdRef, tdCap, tdSt, tdEx, tdOut, tdDur);
      tbody.appendChild(tr);
    });
    tbl.append(thead, tbody);
    wrap.appendChild(tbl);
    parent.appendChild(wrap);
  }

  async function fetchAndRenderDetail(ref, showLoading) {
    abortPendingDetail();
    const reqSeq = ++detailReqSeq;
    const myKind = detailKind;
    const controller = (typeof AbortController !== "undefined") ? new AbortController() : null;
    detailAbort = controller;

    if (showLoading) {
      lastDetailWS = null;
      lastDetailInst = null;
      detailState = "loading";
      detailErrState = null;
      renderDetailStatusMessage();
    }

    const endpoint = myKind === "instance"
      ? "/api/v1/instances/" + encodeURIComponent(ref)
      : "/api/v1/workspaces/" + encodeURIComponent(ref);
    try {
      const data = await apiGet(endpoint, controller ? controller.signal : undefined);
      if (!data) return;
      if (reqSeq !== detailReqSeq || ref !== selectedRef || myKind !== detailKind || els.drawer.hidden) {
        return;
      }
      detailState = "ready";
      detailErrState = null;
      if (myKind === "instance") {
        renderInstanceDetail(data.instance);
      } else {
        renderDetail(data.workspace);
      }
    } catch (err) {
      if (err && err.name === "AbortError") {
        return;
      }
      if (reqSeq !== detailReqSeq || ref !== selectedRef || myKind !== detailKind || els.drawer.hidden) {
        return;
      }
      lastDetailWS = null;
      lastDetailInst = null;
      detailState = "error";
      detailErrState = { is404: Boolean(err && err.status === 404), msg: err ? err.message : "unknown error" };
      renderDetailStatusMessage();
    }
  }

  function openDetail(ref) {
    if (els.drawer.hidden) {
      drawerReturnFocusEl = document.activeElement;
    }
    detailKind = "workspace";
    selectedRef = ref;
    lastDetailWS = null;
    lastDetailInst = null;
    detailState = "loading";
    detailErrState = null;
    if (els.drawerEyebrow) els.drawerEyebrow.textContent = t("drawerEyebrow");
    if (els.drawer) els.drawer.setAttribute("aria-label", t("drawerEyebrow"));
    els.drawer.hidden = false;
    if (els.backdrop) els.backdrop.hidden = false;
    els.drawerTitle.textContent = ref;
    highlightSelectedRow();
    if (els.closeDrawerBtn && typeof els.closeDrawerBtn.focus === "function") {
      try { els.closeDrawerBtn.focus(); } catch (_ignored) {}
    }
    fetchAndRenderDetail(ref, true);
  }

  function openInstanceDetail(ref) {
    if (els.drawer.hidden) {
      drawerReturnFocusEl = document.activeElement;
    }
    detailKind = "instance";
    selectedRef = ref;
    lastDetailWS = null;
    lastDetailInst = null;
    detailState = "loading";
    detailErrState = null;
    if (els.drawerEyebrow) els.drawerEyebrow.textContent = t("instDrawerEyebrow");
    if (els.drawer) els.drawer.setAttribute("aria-label", t("instDrawerEyebrow"));
    els.drawer.hidden = false;
    if (els.backdrop) els.backdrop.hidden = false;
    els.drawerTitle.textContent = ref;
    highlightSelectedRow();
    if (els.closeDrawerBtn && typeof els.closeDrawerBtn.focus === "function") {
      try { els.closeDrawerBtn.focus(); } catch (_ignored) {}
    }
    fetchAndRenderDetail(ref, true);
  }

  function renderInstanceDetail(inst) {
    lastDetailInst = inst;
    clearNode(els.drawerBody);

    const badges = document.createElement("div");
    badges.className = "sheet-badges";
    const stVar = inst.state === "running" ? "ok" : (inst.state === "failed" || inst.anomaly ? "bad" : (inst.state === "creating" || inst.state === "removing" ? "warn" : "muted"));
    badges.appendChild(makeBadge(labelInstState(inst.state), stVar));
    badges.appendChild(makeBadge(labelHealth(inst.health_status), healthVariant(inst.health_status)));
    badges.appendChild(makeBadge(labelRuntime(inst.runtime_kind), "muted"));
    badges.appendChild(makeBadge(t("colIsolation") + ": " + labelIso(inst.isolation_profile), "muted"));
    els.drawerBody.appendChild(badges);

    const dl = document.createElement("dl");
    dl.className = "kv-list";
    if (inst.cluster_alias) addKVRow(dl, t("kvCluster"), inst.cluster_alias);
    addKVRow(dl, t("kvRuntime"), labelRuntime(inst.runtime_kind));
    addKVRow(dl, t("kvWorkload"), inst.workload_type || "-");
    addKVRow(dl, t("colStorage"), labelStorage(inst.storage_backend));
    if (inst.network_mode) addKVRow(dl, t("lblNetMode"), labelNetMode(inst.network_mode));
    addKVRow(dl, t("kvUptime"), inst.uptime_seconds > 0 ? formatIdle(inst.uptime_seconds) : "-");
    addKVRow(dl, t("kvCreated"), inst.created_at || "-");
    addKVRow(dl, t("kvUpdated"), inst.updated_at || "-");
    els.drawerBody.appendChild(dl);

    const meters = buildResourceMeters(inst.resources);
    if (meters) {
      meters.style.margin = "12px 0 0 0";
      els.drawerBody.appendChild(meters);
    }
    appendProjectedMountSubcard(els.drawerBody, inst.projected_mount);
    appendFileSecuritySubcard(els.drawerBody, inst.file_security);
    appendExecJobsTable(els.drawerBody, inst.recent_exec_jobs);
  }

  function renderDetail(ws) {
    lastDetailWS = ws;
    clearNode(els.drawerBody);

    const badges = document.createElement("div");
    badges.className = "sheet-badges";
    badges.appendChild(makeBadge(labelState(ws.state), stateVariant(ws.state, ws.anomaly)));
    badges.appendChild(makeBadge(labelHealth(ws.health_status), healthVariant(ws.health_status)));
    if (ws.runtime_kind && ws.runtime_kind !== "unknown") {
      badges.appendChild(makeBadge(labelRuntime(ws.runtime_kind), "muted"));
    }
    badges.appendChild(makeBadge(t("colIsolation") + ": " + labelIso(ws.isolation_profile), "muted"));
    if (ws.quarantined && ws.health_status !== "quarantined") {
      badges.appendChild(makeBadge(labelHealth("quarantined"), "bad"));
    }
    els.drawerBody.appendChild(badges);

    if (caps.ops && caps.ops.available) {
      const wsActions = document.createElement("div");
      wsActions.className = "sheet-actions";

      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-amber btn-sm";
      revBtn.textContent = t("btnRevokeAccess");
      revBtn.addEventListener("click", function () {
        openOpsModal({
          title: t("btnRevokeAccess"),
          titleFn: function () { return t("btnRevokeAccess"); },
          warning: t("warnRevokeWS", { ref: ws.resource_ref }),
          warningFn: function () { return t("warnRevokeWS", { ref: ws.resource_ref }); },
          path: "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/actions/revoke-access",
          payload: { expected_workspace_generation: ws.workspace_generation },
          submitLabel: t("btnRevokeAccess"),
          submitLabelFn: function () { return t("btnRevokeAccess"); }
        });
      });

      const destBtn = document.createElement("button");
      destBtn.type = "button";
      destBtn.className = "btn btn-destructive btn-sm";
      destBtn.textContent = t("btnDestroyWS");
      destBtn.addEventListener("click", function () {
        openOpsModal({
          title: t("btnDestroyWS"),
          titleFn: function () { return t("btnDestroyWS"); },
          warning: t("warnDestroyWS", { ref: ws.resource_ref }),
          warningFn: function () { return t("warnDestroyWS", { ref: ws.resource_ref }); },
          path: "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/actions/destroy",
          payload: { expected_workspace_generation: ws.workspace_generation },
          requireConfirmRef: ws.resource_ref,
          destructive: true,
          closeDetailOnSuccess: true,
          submitLabel: t("btnDestroyWS"),
          submitLabelFn: function () { return t("btnDestroyWS"); }
        });
      });

      wsActions.append(revBtn, destBtn);
      els.drawerBody.appendChild(wsActions);
    }

    const dl = document.createElement("dl");
    dl.className = "kv-list";
    if (ws.cluster_alias) {
      addKVRow(dl, t("kvCluster"), ws.cluster_alias);
    }
    addKVRow(dl, t("kvTenant"), ws.tenant_alias);
    if (ws.runtime_kind && ws.runtime_kind !== "unknown") {
      addKVRow(dl, t("kvRuntime"), labelRuntime(ws.runtime_kind));
    }
    addKVRow(dl, t("kvGenRev"), "g" + ws.workspace_generation + " / r" + ws.revision);
    addKVRow(dl, t("kvEgress"), labelNet(ws.egress_policy_alias));
    addKVRow(dl, t("kvMem"), formatBytes(ws.total_memory_limit_bytes));
    addKVRow(dl, t("kvAnomaly"), ws.anomaly ? t("bool_true") : t("bool_false"));
    addKVRow(dl, t("kvQuarantined"), ws.quarantined ? t("bool_true") : t("bool_false"));
    addKVRow(dl, t("kvCreated"), ws.created_at || "-");
    addKVRow(dl, t("kvUpdated"), ws.updated_at || "-");
    els.drawerBody.appendChild(dl);

    if (ws.storage) {
      const stoCard = document.createElement("div");
      stoCard.className = "drawer-subcard";
      const stoHead = document.createElement("div");
      stoHead.className = "drawer-subcard-head";
      const stoTitle = document.createElement("span");
      stoTitle.textContent = t("secStorage");
      stoHead.append(stoTitle, makeBadge(labelSync(ws.storage.sync_state), syncStateVariant(ws.storage.sync_state)));
      stoCard.appendChild(stoHead);

      const stoGrid = document.createElement("div");
      stoGrid.className = "mini-stats-grid";
      addSlotAttr(stoGrid, t("lblBackend"), labelStorage(ws.storage.backend));
      const tiers = [];
      if (ws.storage.tier1_tmpfs) tiers.push("T1:tmpfs");
      if (ws.storage.tier2_local) tiers.push("T2:local");
      if (ws.storage.tier3_cloud) tiers.push("T3:cloud");
      addSlotAttr(stoGrid, t("lblTiers"), tiers.length ? tiers.join(" · ") : "-");
      addSlotAttr(stoGrid, t("lblStorageGen"), "g" + (ws.storage.storage_generation || 0) + (ws.storage.etag_short ? (" · " + ws.storage.etag_short) : ""));
      addSlotAttr(stoGrid, t("lblSnapshots"), (ws.storage.snapshot_count || 0) + " (" + formatBytes(ws.storage.snapshot_bytes || 0) + ")");
      if (ws.storage.dirty_pending) {
        addSlotAttr(stoGrid, t("lblDirty"), t("bool_true"));
      }
      if (ws.storage.last_sync_at) {
        addSlotAttr(stoGrid, t("lblLastSync"), formatShortTime(ws.storage.last_sync_at));
      }
      stoCard.appendChild(stoGrid);
      els.drawerBody.appendChild(stoCard);
    }

    appendProjectedMountSubcard(els.drawerBody, ws.projected_mount);

    if (ws.network) {
      const netCard = document.createElement("div");
      netCard.className = "drawer-subcard";
      const netHead = document.createElement("div");
      netHead.className = "drawer-subcard-head";
      const netTitle = document.createElement("span");
      netTitle.textContent = t("secNetwork");
      const netBlocked = Number(ws.network.denied || 0) + Number(ws.network.quota_exceeded || 0) + Number(ws.network.revoked || 0);
      netHead.append(netTitle, makeBadge(labelNetMode(ws.network.mode), netBlocked > 0 ? "warn" : "muted"));
      netCard.appendChild(netHead);

      const netGrid = document.createElement("div");
      netGrid.className = "mini-stats-grid";
      addSlotAttr(netGrid, t("kvEgress"), labelNet(ws.network.policy_alias));
      addSlotAttr(netGrid, t("lblEgressCounts"), (ws.network.allowed || 0) + " / " + (ws.network.denied || 0) + " / " + (ws.network.quota_exceeded || 0) + " / " + (ws.network.revoked || 0));
      if (ws.network.last_blocked_reason) {
        addSlotAttr(netGrid, t("lblLastBlocked"), ws.network.last_blocked_reason + (ws.network.last_blocked_at ? (" · " + formatShortTime(ws.network.last_blocked_at)) : ""));
      }
      netCard.appendChild(netGrid);
      els.drawerBody.appendChild(netCard);
    }

    appendFileSecuritySubcard(els.drawerBody, ws.file_security);
    appendExecJobsTable(els.drawerBody, ws.recent_exec_jobs);

    const slotCount = ws.slots ? ws.slots.length : 0;
    const h3 = document.createElement("div");
    h3.className = "detail-section-title";
    const h3Label = document.createElement("span");
    h3Label.textContent = t("kpiSlots");
    const h3Count = document.createElement("span");
    h3Count.className = "pill pill-mono";
    h3Count.textContent = String(slotCount);
    h3.append(h3Label, h3Count);
    els.drawerBody.appendChild(h3);

    if (!ws.slots || ws.slots.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = t("noSlotsAttached");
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
      left.appendChild(capChip);
      if (sl.capability_source) {
        const srcTag = document.createElement("span");
        srcTag.className = "cap-chip";
        const verPart = (sl.capability_version && sl.capability_version !== "unknown") ? (" v" + sl.capability_version) : "";
        srcTag.textContent = labelCapSource(sl.capability_source) + verPart;
        left.appendChild(srcTag);
      }
      const genTag = document.createElement("span");
      genTag.className = "mono-text";
      genTag.textContent = "g" + sl.slot_generation;
      left.appendChild(genTag);

      head.append(left, makeBadge(labelState(sl.state), stateVariant(sl.state, sl.state === "failed" || sl.state === "outcome_unknown")));
      card.appendChild(head);

      const refLine = document.createElement("div");
      refLine.className = "slot-ref-line";
      refLine.textContent = sl.slot_ref;
      card.appendChild(refLine);

      if (sl.control_lease && sl.control_lease.active) {
        const leaseBanner = document.createElement("div");
        leaseBanner.className = "lease-banner";
        leaseBanner.textContent = t("leaseActiveBanner", {
          holder: sl.control_lease.holder_alias || "holder",
          fence: sl.control_lease.control_fence || 0,
          ttl: formatIdle(sl.control_lease.expires_in_seconds || 0)
        });
        card.appendChild(leaseBanner);
      }

      const meters = buildResourceMeters(sl.resources);
      if (meters) {
        meters.style.marginTop = "8px";
        card.appendChild(meters);
      }

      const grid = document.createElement("div");
      grid.className = "slot-kv";
      addSlotAttr(grid, t("slotAccess"), labelAccess(sl.access_mode));
      addSlotAttr(grid, t("slotUptime"), sl.uptime_seconds > 0 ? formatIdle(sl.uptime_seconds) : "-");
      addSlotAttr(grid, t("slotIdleTTL"), formatIdle(sl.idle_seconds) + (sl.idle_ttl_seconds > 0 ? (" / " + formatIdle(sl.idle_ttl_seconds)) : ""));
      if (sl.max_lifetime_seconds > 0) {
        addSlotAttr(grid, t("slotMaxLife"), formatIdle(sl.max_lifetime_seconds));
      }
      addSlotAttr(grid, t("slotMem"), formatBytes(sl.memory_limit_bytes));
      if (sl.nano_cpus > 0 || sl.pids_limit > 0) {
        const cpuTxt = sl.nano_cpus > 0 ? ((sl.nano_cpus / 1e9).toFixed(1) + "c") : "-";
        addSlotAttr(grid, t("slotCPUPIDsLimit"), cpuTxt + " / " + (sl.pids_limit || "-"));
      }
      if (sl.adapter_kind) {
        addSlotAttr(grid, t("slotAdapter"), sl.adapter_kind);
      }
      if (sl.workspace_mount_mode) {
        addSlotAttr(grid, t("slotMount"), sl.workspace_mount_mode);
      }
      if (sl.spec_digest_short) {
        addSlotAttr(grid, t("slotDigest"), sl.spec_digest_short);
      }
      if (sl.projected_mount && sl.projected_mount.mount_mode) {
        addSlotAttr(grid, t("slotProjectedMount"), labelProjectedMountMode(sl.projected_mount.mount_mode) + (sl.projected_mount.tmpfs_bytes ? (" · " + formatBytes(sl.projected_mount.tmpfs_bytes)) : ""));
      }
      addSlotAttr(grid, t("slotExecSessions"), (sl.active_exec_jobs || 0) + " / " + (sl.active_live_conns || 0) + " / " + (sl.active_gateway_conns || 0) + " / " + (sl.active_recordings || 0));
      addSlotAttr(grid, t("slotEgress"), labelNet(sl.egress_policy_alias));
      addSlotAttr(grid, t("slotWarmPin"), (sl.warm_hit ? t("warmHit") : t("coldStart")) + " · " + (sl.pinned ? t("pinned") : t("unpinned")) + " · " + (sl.active_stream ? t("streamLive") : t("streamIdle")));
      addSlotAttr(grid, t("slotErrCat"), labelErrCat(sl.error_category));
      card.appendChild(grid);

      const slotActions = document.createElement("div");
      slotActions.className = "slot-actions";

      if (caps.frame_preview && caps.frame_preview.available) {
        const frameBtn = document.createElement("button");
        frameBtn.type = "button";
        frameBtn.className = "btn btn-sm";
        frameBtn.textContent = t("btnFramePreview");
        frameBtn.addEventListener("click", function () { openFramePreviewModal(ws, sl); });
        slotActions.appendChild(frameBtn);
      }
      if (caps.live && caps.live.available) {
        const liveBtn = document.createElement("button");
        liveBtn.type = "button";
        liveBtn.className = "btn btn-emerald btn-sm";
        liveBtn.textContent = caps.live.takeover_authorized ? t("btnLiveTakeover") : t("btnLiveView");
        liveBtn.addEventListener("click", function () { openLiveModal(ws, sl); });
        slotActions.appendChild(liveBtn);
      }
      if (caps.playback && caps.playback.available) {
        const recBtn = document.createElement("button");
        recBtn.type = "button";
        recBtn.className = "btn btn-sm";
        recBtn.textContent = t("btnRecordings");
        recBtn.addEventListener("click", function () { openRecordingsModal(ws, sl); });
        slotActions.appendChild(recBtn);
      }
      if (caps.ops && caps.ops.available) {
        const revSlotBtn = document.createElement("button");
        revSlotBtn.type = "button";
        revSlotBtn.className = "btn btn-amber btn-sm";
        revSlotBtn.textContent = t("btnRevoke");
        revSlotBtn.addEventListener("click", function () {
          openOpsModal({
            title: t("btnRevoke") + " (" + sl.capability_type + ")",
            titleFn: function () { return t("btnRevoke") + " (" + sl.capability_type + ")"; },
            warning: t("warnRevokeSlot"),
            warningFn: function () { return t("warnRevokeSlot"); },
            path: "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/actions/revoke-access",
            payload: { expected_workspace_generation: ws.workspace_generation, expected_slot_generation: sl.slot_generation },
            submitLabel: t("btnRevoke"),
            submitLabelFn: function () { return t("btnRevoke"); }
          });
        });

        const detSlotBtn = document.createElement("button");
        detSlotBtn.type = "button";
        detSlotBtn.className = "btn btn-destructive btn-sm";
        detSlotBtn.textContent = t("btnDetach");
        detSlotBtn.addEventListener("click", function () {
          openOpsModal({
            title: t("btnDetach") + " (" + sl.capability_type + ")",
            titleFn: function () { return t("btnDetach") + " (" + sl.capability_type + ")"; },
            warning: t("warnDetachSlot"),
            warningFn: function () { return t("warnDetachSlot"); },
            path: "/api/v1/workspaces/" + encodeURIComponent(ws.resource_ref) + "/slots/" + encodeURIComponent(sl.slot_ref) + "/actions/detach",
            payload: { expected_workspace_generation: ws.workspace_generation, expected_slot_generation: sl.slot_generation },
            destructive: true,
            submitLabel: t("btnDetach"),
            submitLabelFn: function () { return t("btnDetach"); }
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
        showErrorKey("errInitSession", { msg: err ? err.message : "unknown error" });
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
      renderWorkspaceList(list, false);
      if (selectedRef && !els.drawer.hidden) {
        fetchAndRenderDetail(selectedRef, false);
      }
      if (activeTab === "instances") {
        refreshInstances();
      } else if (activeTab === "runtimes") {
        refreshRuntimes();
      } else if (activeTab === "operations") {
        refreshOperations();
      }
    } catch (err) {
      if (!loggingOut && reqSeq === listReqSeq) {
        showErrorKey("errRefresh", { msg: err ? err.message : "unknown error" });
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
      const subj = data.principal.subject;
      els.subject.textContent = subj;
      els.subject.hidden = false;
      if (els.sidebarSubject) {
        els.sidebarSubject.textContent = subj;
      }
      if (els.sidebarAvatar) {
        const clean = subj.replace(/[^A-Za-z0-9]/g, "");
        els.sidebarAvatar.textContent = (clean.slice(0, 2) || "OP").toUpperCase();
      }
    }
    if (data.principal && data.principal.role) {
      sessionRole = data.principal.role;
      if (els.sidebarRole) {
        els.sidebarRole.textContent = labelRole(sessionRole);
      }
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
    lastWorkspaceList = null;
    els.firstPageBtn.disabled = true;
    els.nextPageBtn.disabled = true;
  }

  function cycleThemeMode() {
    themeMode = themeMode === "system" ? "light" : (themeMode === "light" ? "dark" : "system");
    applyThemeMode();
  }

  function toggleLanguage() {
    currentLang = currentLang === "zh" ? "en" : "zh";
    applyLanguage();
  }

  if (colorSchemeMQ && typeof colorSchemeMQ.addEventListener === "function") {
    colorSchemeMQ.addEventListener("change", function () {
      if (themeMode === "system") applyThemeMode();
    });
  }

  if (mobileMQ && typeof mobileMQ.addEventListener === "function") {
    mobileMQ.addEventListener("change", function () {
      if (!mobileMQ.matches) {
        closeMobileSidebar();
      } else {
        syncSidebarA11y();
      }
    });
  }

  if (els.themeToggleBtn) {
    els.themeToggleBtn.addEventListener("click", cycleThemeMode);
  }
  if (els.sidebarThemeBtn) {
    els.sidebarThemeBtn.addEventListener("click", cycleThemeMode);
  }
  if (els.langToggleBtn) {
    els.langToggleBtn.addEventListener("click", toggleLanguage);
  }
  if (els.sidebarLangBtn) {
    els.sidebarLangBtn.addEventListener("click", toggleLanguage);
  }
  if (els.sidebarToggleBtn) {
    els.sidebarToggleBtn.addEventListener("click", toggleSidebar);
  }
  if (els.sidebarBackdrop) {
    els.sidebarBackdrop.addEventListener("click", closeMobileSidebar);
  }
  if (els.sidebarBrandBtn) {
    els.sidebarBrandBtn.addEventListener("click", function () { applyQuickFilter("all"); });
  }
  if (els.navWorkspaces) {
    els.navWorkspaces.addEventListener("click", function () { switchTab("workspaces"); });
  }
  if (els.navInstances) {
    els.navInstances.addEventListener("click", function () { switchTab("instances"); });
  }
  if (els.navRuntimes) {
    els.navRuntimes.addEventListener("click", function () { switchTab("runtimes"); });
  }
  if (els.navOperations) {
    els.navOperations.addEventListener("click", function () { switchTab("operations"); });
  }
  function bindCollapsible(groupEl, btnEl) {
    if (!groupEl || !btnEl) return;
    btnEl.addEventListener("click", function () {
      const isOpen = groupEl.classList.toggle("open");
      btnEl.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });
  }
  bindCollapsible(els.navGroupFleet, els.navGroupFleetBtn);
  bindCollapsible(els.navGroupFilters, els.navGroupFiltersBtn);
  document.querySelectorAll("[data-quick-filter]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      applyQuickFilter(btn.getAttribute("data-quick-filter") || "all");
    });
  });
  if (els.sidebarRefreshBtn) {
    els.sidebarRefreshBtn.addEventListener("click", function () {
      clearSuccess();
      refreshAll();
    });
  }
  if (els.sidebarPollBtn) {
    els.sidebarPollBtn.addEventListener("click", function () {
      els.togglePollBtn.click();
    });
  }

  if (els.tabWorkspaces) {
    els.tabWorkspaces.addEventListener("click", function () { switchTab("workspaces"); });
  }
  if (els.tabInstances) {
    els.tabInstances.addEventListener("click", function () { switchTab("instances"); });
  }
  if (els.tabRuntimes) {
    els.tabRuntimes.addEventListener("click", function () { switchTab("runtimes"); });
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
      showErrorKey("errSignOutHttp", { status: resp.status });
      if (pollEnabled) schedulePoll();
    } catch (_err) {
      loggingOut = false;
      pollEnabled = prevPollEnabled;
      syncPollUI();
      els.logoutBtn.disabled = false;
      showErrorKey("errSignOutNet");
      if (pollEnabled) schedulePoll();
    }
  });

  els.filterForm.addEventListener("submit", function (ev) {
    ev.preventDefault();
    appliedFilters = {
      state: els.filterState.value,
      isolation: els.filterIso.value,
      runtime: els.filterRuntime ? els.filterRuntime.value : "",
      storage: els.filterStorage ? els.filterStorage.value : "",
      capability: els.filterCap.value.trim().toLowerCase(),
      quarantined: els.filterQuar.value,
      anomaly: els.filterAnom.value,
      securityOnly: false
    };
    const isAll = !appliedFilters.state && !appliedFilters.isolation && !appliedFilters.runtime && !appliedFilters.storage && !appliedFilters.capability && !appliedFilters.quarantined && !appliedFilters.anomaly;
    syncQuickFilterNav(isAll ? "all" : "");
    clearCursorsAndDisablePagination();
    listReqSeq++;
    refreshAll();
  });

  els.resetBtn.addEventListener("click", function () {
    els.filterState.value = "";
    els.filterIso.value = "";
    if (els.filterRuntime) els.filterRuntime.value = "";
    if (els.filterStorage) els.filterStorage.value = "";
    els.filterCap.value = "";
    els.filterQuar.value = "";
    els.filterAnom.value = "";
    appliedFilters = { state: "", isolation: "", runtime: "", storage: "", capability: "", quarantined: "", anomaly: "", securityOnly: false };
    syncQuickFilterNav("all");
    clearCursorsAndDisablePagination();
    listReqSeq++;
    refreshAll();
  });

  function clearInstCursors() {
    instCurrentCursor = "";
    instNextCursor = "";
    lastInstanceList = null;
    if (els.instFirstPageBtn) els.instFirstPageBtn.disabled = true;
    if (els.instNextPageBtn) els.instNextPageBtn.disabled = true;
  }

  if (els.instFilterForm) {
    els.instFilterForm.addEventListener("submit", function (ev) {
      ev.preventDefault();
      instAppliedFilters = {
        runtime: els.instFilterRuntime ? els.instFilterRuntime.value : "",
        state: els.instFilterState ? els.instFilterState.value : "",
        isolation: els.instFilterIso ? els.instFilterIso.value : "",
        storage: els.instFilterStorage ? els.instFilterStorage.value : ""
      };
      clearInstCursors();
      refreshInstances();
    });
  }
  if (els.instResetBtn) {
    els.instResetBtn.addEventListener("click", function () {
      if (els.instFilterRuntime) els.instFilterRuntime.value = "";
      if (els.instFilterState) els.instFilterState.value = "";
      if (els.instFilterIso) els.instFilterIso.value = "";
      if (els.instFilterStorage) els.instFilterStorage.value = "";
      instAppliedFilters = { runtime: "", state: "", isolation: "", storage: "" };
      clearInstCursors();
      refreshInstances();
    });
  }
  if (els.instFirstPageBtn) {
    els.instFirstPageBtn.addEventListener("click", function () {
      clearInstCursors();
      refreshInstances();
    });
  }
  if (els.instNextPageBtn) {
    els.instNextPageBtn.addEventListener("click", function () {
      if (instNextCursor) {
        instCurrentCursor = instNextCursor;
        instNextCursor = "";
        lastInstanceList = null;
        els.instNextPageBtn.disabled = true;
        refreshInstances();
      }
    });
  }

  els.firstPageBtn.addEventListener("click", function () {
    clearCursorsAndDisablePagination();
    listReqSeq++;
    refreshAll();
  });

  els.nextPageBtn.addEventListener("click", function () {
    if (nextCursor) {
      currentCursor = nextCursor;
      nextCursor = "";
      lastWorkspaceList = null;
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

  function trapModalTab(ev) {
    if (els.modal.hidden || ev.key !== "Tab") return;
    const focusables = Array.prototype.filter.call(
      els.modal.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), video[controls], a[href], [tabindex]:not([tabindex="-1"])'),
      function (el) { return el.offsetParent !== null; }
    );
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (ev.shiftKey) {
      if (document.activeElement === first || !els.modal.contains(document.activeElement)) {
        ev.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !els.modal.contains(document.activeElement)) {
      ev.preventDefault();
      first.focus();
    }
  }

  document.addEventListener("keydown", function (ev) {
    if (!els.modal.hidden && ev.key === "Tab") {
      trapModalTab(ev);
      return;
    }
    if ((ev.metaKey || ev.ctrlKey) && (ev.key === "b" || ev.key === "B")) {
      ev.preventDefault();
      toggleSidebar();
      return;
    }
    if (ev.key === "Escape") {
      if (!els.modal.hidden) {
        closeModal();
      } else if (!els.drawer.hidden) {
        closeDetail();
      } else {
        closeMobileSidebar();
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

  syncSidebarA11y();
  applyThemeMode();
  applyLanguage();
  initSession().then(function (ok) {
    if (ok) {
      refreshAll().then(schedulePoll);
    }
  }).catch(function (err) {
    showErrorKey("errInitSession", { msg: err ? err.message : "unknown error" });
  });
})();
