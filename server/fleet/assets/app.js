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
  let opsReqSeq = 0;
  let detailReqSeq = 0;
  let detailAbort = null;
  let detailState = "idle";
  let detailErrState = null;
  let drawerReturnFocusEl = null;
  let currentCursor = "";
  let nextCursor = "";
  let selectedRef = "";
  let activeTab = "workspaces";
  let currentLang = (navigator.language && navigator.language.toLowerCase().indexOf("zh") === 0) ? "zh" : "en";
  let themeMode = "system";
  const colorSchemeMQ = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  const mobileMQ = window.matchMedia ? window.matchMedia("(max-width: 960px)") : null;
  let lastOverview = null;
  let lastWorkspaceList = null;
  let lastOperations = null;
  let lastDetailWS = null;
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
    closeModalBtn: document.getElementById("close-modal-btn"),
    sidebarShell: document.getElementById("sidebar-shell"),
    sidebar: document.getElementById("app-sidebar"),
    sidebarBackdrop: document.getElementById("sidebar-backdrop"),
    wsDesc: document.getElementById("ws-desc"),
    sidebarToggleBtn: document.getElementById("sidebar-toggle-btn"),
    sidebarBrandBtn: document.getElementById("sidebar-brand-btn"),
    sidebarPostureSub: document.getElementById("sidebar-posture-sub"),
    navWorkspaces: document.getElementById("nav-workspaces"),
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
      navOperations: "Activity Log",
      navQuickFilters: "Quick Views",
      qfAll: "All Workspaces",
      qfReady: "Running",
      qfAnomaly: "Needs Attention",
      qfQuarantined: "Isolated",
      qfMicrovm: "MicroVM Only",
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
      kpiWorkspaces: "Workspaces",
      kpiSlots: "Total Slots",
      kpiWarmPool: "Warm Standby",
      kpiAnomalies: "Alerts & Isolated",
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
      navOperations: "操作记录",
      navQuickFilters: "快捷筛选",
      qfAll: "全部工作区",
      qfReady: "运行中",
      qfAnomaly: "存在异常",
      qfQuarantined: "已隔离",
      qfMicrovm: "仅微虚拟机",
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
      kpiWorkspaces: "工作区数量",
      kpiSlots: "槽位总数",
      kpiWarmPool: "预热待命池",
      kpiAnomalies: "异常与隔离",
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
      p.textContent = detailErrState.is404
        ? t("wsGone")
        : t("wsUnavailable", { msg: detailErrState.msg });
    }
    els.drawerBody.appendChild(p);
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
      els.drawer.setAttribute("aria-label", t("drawerEyebrow"));
    }
    if (els.closeModalBtn) {
      els.closeModalBtn.setAttribute("aria-label", t("ariaCloseModal"));
      els.closeModalBtn.title = t("ariaCloseModal");
    }
    if (els.breadcrumbCurrent) {
      els.breadcrumbCurrent.textContent = activeTab === "workspaces" ? t("navWorkspaces") : t("navOperations");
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
    if (lastOperations) renderOperations(lastOperations);
    if (!els.drawer.hidden) {
      if (detailState === "ready" && lastDetailWS && lastDetailWS.resource_ref === selectedRef) {
        renderDetail(lastDetailWS);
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
    els.filterCap.value = "";
    els.filterQuar.value = "";
    els.filterAnom.value = "";
    if (key === "ready") {
      els.filterState.value = "ready";
    } else if (key === "anomaly") {
      els.filterAnom.value = "true";
    } else if (key === "quarantined") {
      els.filterQuar.value = "true";
    } else if (key === "microvm") {
      els.filterIso.value = "microvm";
    }
    appliedFilters = {
      state: els.filterState.value,
      isolation: els.filterIso.value,
      capability: "",
      quarantined: els.filterQuar.value,
      anomaly: els.filterAnom.value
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
    const showTabs = Boolean(caps.audit_ledger || activeNames.length > 0);
    if (els.navOperationsWrap) {
      els.navOperationsWrap.hidden = !showTabs;
    }
    if (els.viewTabs) {
      els.viewTabs.hidden = !showTabs;
      if (!showTabs && activeTab !== "workspaces") {
        switchTab("workspaces");
      }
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
    els.tabWorkspaces.classList.toggle("active", isWS);
    els.tabWorkspaces.setAttribute("aria-selected", isWS ? "true" : "false");
    els.tabOperations.classList.toggle("active", !isWS);
    els.tabOperations.setAttribute("aria-selected", !isWS ? "true" : "false");
    if (els.navWorkspaces) {
      els.navWorkspaces.classList.toggle("active", isWS);
      if (isWS) els.navWorkspaces.setAttribute("aria-current", "page");
      else els.navWorkspaces.removeAttribute("aria-current");
    }
    if (els.navOperations) {
      els.navOperations.classList.toggle("active", !isWS);
      if (!isWS) els.navOperations.setAttribute("aria-current", "page");
      else els.navOperations.removeAttribute("aria-current");
    }
    if (els.breadcrumbCurrent) {
      els.breadcrumbCurrent.textContent = isWS ? t("navWorkspaces") : t("navOperations");
    }
    els.workspacesPanel.hidden = !isWS;
    els.operationsPanel.hidden = isWS;
    closeMobileSidebar();
    if (!isWS) {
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

  function renderOverview(data) {
    lastOverview = data;
    renderProjectionBanner(data.projection);
    els.kpiWS.textContent = String(data.workspaces_total);
    if (els.navWSCount) {
      els.navWSCount.textContent = String(data.workspaces_total);
    }
    els.kpiWSSub.textContent = formatStateCounts(data.workspaces_by_state, t("noWorkspaces"));
    els.kpiSlots.textContent = String(data.slots_total);
    els.kpiSlotsSub.textContent = formatCounts(data.slots_by_capability, t("noActiveSlots"));
    if (data.warm_pool && data.warm_pool.available) {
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
    els.kpiAnom.textContent = String(data.anomaly_workspaces) + " / " + String(data.quarantined_slots);
    const anomN = Number(data.anomaly_workspaces || 0);
    els.kpiAnomSub.textContent = t("anomSub", {
      ws: anomN,
      alertWord: anomN === 1 ? t("wordAlertOne") : t("wordAlertMany"),
      q: data.quarantined_slots,
      n: data.quarantined_running
    });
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

  function renderWorkspaceList(data, isLangRerender) {
    lastWorkspaceList = data;
    clearNode(els.tbody);
    if (!isLangRerender) {
      nextCursor = data.next_cursor || "";
      els.firstPageBtn.disabled = currentCursor === "";
      els.nextPageBtn.disabled = nextCursor === "";
    }
    const revSuffix = (data.projection && data.projection.revision !== undefined) ? t("revTag", { r: data.projection.revision }) : "";
    els.listMeta.textContent = t("listMeta", { matched: data.total_matched, showing: data.items ? data.items.length : 0 }) + revSuffix;

    if (!data.items || data.items.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 10;
      td.className = "empty-cell";
      td.textContent = t("emptyWorkspaces");
      tr.appendChild(td);
      els.tbody.appendChild(tr);
      return;
    }

    data.items.forEach(function (ws) {
      const tr = document.createElement("tr");
      tr.className = "clickable-row" + (ws.resource_ref === selectedRef && !els.drawer.hidden ? " selected-row" : "");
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

      const tdIso = document.createElement("td");
      tdIso.textContent = labelIso(ws.isolation_profile);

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
      tdEgress.className = "mono-text";
      tdEgress.textContent = labelNet(ws.egress_policy_alias);

      const tdIdle = document.createElement("td");
      tdIdle.className = "num mono-text";
      tdIdle.textContent = formatIdle(ws.max_idle_seconds);

      const tdGen = document.createElement("td");
      tdGen.className = "num mono-text";
      tdGen.textContent = "g" + ws.workspace_generation + " / r" + ws.revision;
      tdGen.title = t("versionTip", { g: ws.workspace_generation, r: ws.revision });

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
    const prevRef = selectedRef;
    selectedRef = "";
    lastDetailWS = null;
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

  async function fetchAndRenderDetail(ref, showLoading) {
    abortPendingDetail();
    const reqSeq = ++detailReqSeq;
    const controller = (typeof AbortController !== "undefined") ? new AbortController() : null;
    detailAbort = controller;

    if (showLoading) {
      lastDetailWS = null;
      detailState = "loading";
      detailErrState = null;
      renderDetailStatusMessage();
    }

    try {
      const data = await apiGet("/api/v1/workspaces/" + encodeURIComponent(ref), controller ? controller.signal : undefined);
      if (!data) return;
      if (reqSeq !== detailReqSeq || ref !== selectedRef || els.drawer.hidden) {
        return;
      }
      detailState = "ready";
      detailErrState = null;
      renderDetail(data.workspace);
    } catch (err) {
      if (err && err.name === "AbortError") {
        return;
      }
      if (reqSeq !== detailReqSeq || ref !== selectedRef || els.drawer.hidden) {
        return;
      }
      lastDetailWS = null;
      detailState = "error";
      detailErrState = { is404: Boolean(err && err.status === 404), msg: err ? err.message : "unknown error" };
      renderDetailStatusMessage();
    }
  }

  function openDetail(ref) {
    if (els.drawer.hidden) {
      drawerReturnFocusEl = document.activeElement;
    }
    selectedRef = ref;
    lastDetailWS = null;
    detailState = "loading";
    detailErrState = null;
    els.drawer.hidden = false;
    if (els.backdrop) els.backdrop.hidden = false;
    els.drawerTitle.textContent = ref;
    highlightSelectedRow();
    if (els.closeDrawerBtn && typeof els.closeDrawerBtn.focus === "function") {
      try { els.closeDrawerBtn.focus(); } catch (_ignored) {}
    }
    fetchAndRenderDetail(ref, true);
  }

  function renderDetail(ws) {
    lastDetailWS = ws;
    clearNode(els.drawerBody);

    const badges = document.createElement("div");
    badges.className = "sheet-badges";
    badges.appendChild(makeBadge(labelState(ws.state), stateVariant(ws.state, ws.anomaly)));
    badges.appendChild(makeBadge(labelHealth(ws.health_status), healthVariant(ws.health_status)));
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
    addKVRow(dl, t("kvGenRev"), "g" + ws.workspace_generation + " / r" + ws.revision);
    addKVRow(dl, t("kvEgress"), labelNet(ws.egress_policy_alias));
    addKVRow(dl, t("kvMem"), formatBytes(ws.total_memory_limit_bytes));
    addKVRow(dl, t("kvAnomaly"), ws.anomaly ? t("bool_true") : t("bool_false"));
    addKVRow(dl, t("kvQuarantined"), ws.quarantined ? t("bool_true") : t("bool_false"));
    addKVRow(dl, t("kvCreated"), ws.created_at || "-");
    addKVRow(dl, t("kvUpdated"), ws.updated_at || "-");
    els.drawerBody.appendChild(dl);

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
      const genTag = document.createElement("span");
      genTag.className = "mono-text";
      genTag.textContent = "g" + sl.slot_generation;
      left.append(capChip, genTag);

      head.append(left, makeBadge(labelState(sl.state), stateVariant(sl.state, sl.state === "failed" || sl.state === "outcome_unknown")));
      card.appendChild(head);

      const refLine = document.createElement("div");
      refLine.className = "slot-ref-line";
      refLine.textContent = sl.slot_ref;
      card.appendChild(refLine);

      const grid = document.createElement("div");
      grid.className = "slot-kv";
      addSlotAttr(grid, t("slotAccess"), labelAccess(sl.access_mode));
      addSlotAttr(grid, t("slotIdle"), formatIdle(sl.idle_seconds));
      addSlotAttr(grid, t("slotMem"), formatBytes(sl.memory_limit_bytes));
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
      if (activeTab === "operations") {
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
      capability: els.filterCap.value.trim().toLowerCase(),
      quarantined: els.filterQuar.value,
      anomaly: els.filterAnom.value
    };
    const isAll = !appliedFilters.state && !appliedFilters.isolation && !appliedFilters.capability && !appliedFilters.quarantined && !appliedFilters.anomaly;
    syncQuickFilterNav(isAll ? "all" : "");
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
    syncQuickFilterNav("all");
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
