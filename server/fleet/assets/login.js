(function () {
  "use strict";
  const form = document.getElementById("fleet-login-form");
  const tokenField = document.getElementById("token-field");
  const input = document.getElementById("admin-token");
  const submitBtn = document.getElementById("submit-btn");
  const mtlsBtn = document.getElementById("mtls-btn");
  const errEl = document.getElementById("login-error");
  const themeBtn = document.getElementById("theme-toggle-btn");

  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
    });
  }

  function showError(msg) {
    errEl.textContent = msg;
    errEl.hidden = false;
  }

  function clearError() {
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
      showError("Too many authentication attempts. Please wait and retry.");
    } else if (resp.status === 403) {
      showError("Access denied: origin or administrator role rejected.");
    } else {
      showError("Authentication failed. Verify your Fleet administrator credentials.");
    }
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    clearError();
    const token = input.value.trim();
    input.value = "";
    if (!token) {
      showError("Fleet admin token is required.");
      return;
    }
    submitBtn.disabled = true;
    try {
      await exchangeSession({
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json"
      });
    } catch (_err) {
      showError("Unable to reach Fleet Console session endpoint.");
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
        showError("Unable to reach Fleet Console mTLS session endpoint.");
      } finally {
        mtlsBtn.disabled = false;
      }
    });
  }

  fetch("/auth/mode", { credentials: "same-origin" })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (data) {
      if (data && data.auth_mode === "mtls" && mtlsBtn) {
        if (tokenField) { tokenField.hidden = true; }
        input.required = false;
        submitBtn.hidden = true;
        mtlsBtn.hidden = false;
      }
    })
    .catch(function () {});

  // Enable submit strictly after the JS submit handler is bound so tokens can
  // never fall back to a native browser GET form navigation.
  submitBtn.disabled = false;
})();
