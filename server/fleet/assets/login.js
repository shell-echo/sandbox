(function () {
  "use strict";
  const form = document.getElementById("fleet-login-form");
  const tokenField = document.getElementById("token-field");
  const input = document.getElementById("admin-token");
  const submitBtn = document.getElementById("submit-btn");
  const mtlsBtn = document.getElementById("mtls-btn");
  const subtitleEl = document.getElementById("login-subtitle");
  const hintEl = document.getElementById("login-hint");
  const errEl = document.getElementById("login-error");
  const themeBtn = document.getElementById("theme-toggle-btn");
  const themeLabel = document.getElementById("theme-label");
  const langBtn = document.getElementById("lang-toggle-btn");
  const langLabel = document.getElementById("lang-label");

  const DICT = {
    en: {
      docTitle: "Sandbox Fleet Console — Sign In",
      badge: "Secure Operations Console",
      title: "Sandbox Fleet Console",
      subtitle: "Enter your administrator token to sign in. Your session stays short-lived and can be revoked anytime.",
      subtitleMtls: "Sign in using your verified browser client certificate. Your session stays short-lived and can be revoked anytime.",
      tokenLabel: "Admin Access Token",
      tokenPlaceholder: "Paste your administrator token",
      submitBtn: "Sign In",
      mtlsBtn: "Sign In with Client Certificate",
      hint: "Your token is verified server-side for a secure browser session and is never placed in URLs or local storage.",
      hintMtls: "Your client certificate is verified server-side for a secure browser session and is never placed in URLs or local storage.",
      langNext: "中文",
      langAria: "Switch language to Chinese",
      themeSystem: "System",
      themeLight: "Light",
      themeDark: "Dark",
      themeAria: "Theme mode: {mode}. Click to switch.",
      err429: "Too many sign-in attempts. Please wait a moment and try again.",
      err403: "Access denied. Check your browser origin or administrator permissions.",
      errAuth: "Sign-in failed. Please verify your administrator token.",
      errAuthMtls: "Certificate sign-in failed. Please verify your client certificate and administrator permissions.",
      errEmpty: "Please enter an administrator token.",
      errNet: "Cannot reach the console server. Please check if the service is running.",
      errMtlsNet: "Cannot reach the certificate sign-in endpoint."
    },
    zh: {
      docTitle: "Sandbox 控制台 — 登录",
      badge: "安全运维控制台",
      title: "Sandbox 控制台",
      subtitle: "请输入管理员访问令牌登录；会话设有有效期，支持随时手动退出或服务端立即失效。",
      subtitleMtls: "请使用浏览器客户端证书登录；会话设有有效期，支持随时手动退出或服务端立即失效。",
      tokenLabel: "管理员访问令牌（Token）",
      tokenPlaceholder: "粘贴管理员 Token",
      submitBtn: "登录控制台",
      mtlsBtn: "使用客户端证书登录",
      hint: "访问令牌仅在服务端验证并签发安全会话，不会出现在网址中，也不会保存在浏览器本地存储里。",
      hintMtls: "客户端证书仅在服务端验证并签发安全会话，不会出现在网址中，也不会保存在浏览器本地存储里。",
      langNext: "EN",
      langAria: "切换为英文界面",
      themeSystem: "跟随系统",
      themeLight: "浅色",
      themeDark: "深色",
      themeAria: "当前主题模式：{mode}，点击切换",
      err429: "登录尝试过于频繁，请稍等片刻再试。",
      err403: "无权访问：当前来源或管理员角色未获授权。",
      errAuth: "登录失败，请检查管理员令牌是否正确。",
      errAuthMtls: "证书登录失败，请确认客户端证书有效且已获得管理员授权。",
      errEmpty: "请输入管理员访问令牌。",
      errNet: "无法连接到控制台服务，请确认服务正在运行。",
      errMtlsNet: "无法连接到证书登录服务。"
    }
  };

  let lang = (navigator.language && navigator.language.toLowerCase().indexOf("zh") === 0) ? "zh" : "en";
  let themeMode = "system";
  let isMtlsMode = false;
  let lastErrorKey = "";
  const colorSchemeMQ = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function t(key, vars) {
    const pack = DICT[lang] || DICT.en;
    let out = pack[key] !== undefined ? pack[key] : (DICT.en[key] || key);
    if (vars) {
      Object.keys(vars).forEach(function (k) {
        out = out.split("{" + k + "}").join(String(vars[k]));
      });
    }
    return out;
  }

  function applyTheme() {
    const resolved = themeMode === "system"
      ? (colorSchemeMQ && colorSchemeMQ.matches ? "dark" : "light")
      : themeMode;
    document.documentElement.dataset.themeMode = themeMode;
    document.documentElement.dataset.theme = resolved;
    const modeLabel = themeMode === "system"
      ? t("themeSystem")
      : (themeMode === "light" ? t("themeLight") : t("themeDark"));
    if (themeLabel) {
      themeLabel.textContent = modeLabel;
    }
    if (themeBtn) {
      const aria = t("themeAria", { mode: modeLabel });
      themeBtn.setAttribute("aria-label", aria);
      themeBtn.title = aria;
    }
  }

  function applyLang() {
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    document.title = t("docTitle");
    document.querySelectorAll("[data-i18n]").forEach(function (el) {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    if (subtitleEl) {
      subtitleEl.textContent = isMtlsMode ? t("subtitleMtls") : t("subtitle");
    }
    if (hintEl) {
      hintEl.textContent = isMtlsMode ? t("hintMtls") : t("hint");
    }
    if (input) {
      input.placeholder = t("tokenPlaceholder");
    }
    if (langLabel) {
      langLabel.textContent = t("langNext");
    }
    if (langBtn) {
      langBtn.setAttribute("aria-label", t("langAria"));
      langBtn.title = t("langAria");
    }
    applyTheme();
    if (lastErrorKey && !errEl.hidden) {
      errEl.textContent = t(lastErrorKey);
    }
  }

  if (colorSchemeMQ && typeof colorSchemeMQ.addEventListener === "function") {
    colorSchemeMQ.addEventListener("change", function () {
      if (themeMode === "system") applyTheme();
    });
  }

  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      themeMode = themeMode === "system" ? "light" : (themeMode === "light" ? "dark" : "system");
      applyTheme();
    });
  }

  if (langBtn) {
    langBtn.addEventListener("click", function () {
      lang = lang === "zh" ? "en" : "zh";
      applyLang();
    });
  }

  function showError(key) {
    lastErrorKey = key;
    errEl.textContent = t(key);
    errEl.hidden = false;
  }

  function clearError() {
    lastErrorKey = "";
    errEl.textContent = "";
    errEl.hidden = true;
  }

  async function exchangeSession(headers) {
    const resp = await fetch("/auth/session", {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: "{}"
    });
    if (resp.status === 201) {
      window.location.assign("/");
      return;
    }
    if (resp.status === 429) {
      showError("err429");
    } else if (resp.status === 403) {
      showError("err403");
    } else {
      showError(isMtlsMode ? "errAuthMtls" : "errAuth");
    }
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    clearError();
    const token = input.value.trim();
    input.value = "";
    if (!token) {
      showError("errEmpty");
      return;
    }
    submitBtn.disabled = true;
    try {
      await exchangeSession({
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json"
      });
    } catch (_err) {
      showError("errNet");
    } finally {
      submitBtn.disabled = false;
    }
  });

  if (mtlsBtn) {
    mtlsBtn.addEventListener("click", async function () {
      clearError();
      mtlsBtn.disabled = true;
      try {
        await exchangeSession({ "Content-Type": "application/json" });
      } catch (_err) {
        showError("errMtlsNet");
      } finally {
        mtlsBtn.disabled = false;
      }
    });
  }

  fetch("/auth/mode", { credentials: "same-origin" })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (data) {
      if (data && data.auth_mode === "mtls" && mtlsBtn) {
        isMtlsMode = true;
        if (tokenField) { tokenField.hidden = true; }
        input.required = false;
        submitBtn.hidden = true;
        mtlsBtn.hidden = false;
        applyLang();
      }
    })
    .catch(function () {});

  applyLang();
  // Enable submit strictly after the JS submit handler is bound so tokens can
  // never fall back to a native browser GET form navigation.
  submitBtn.disabled = false;
})();
