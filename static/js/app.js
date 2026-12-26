(() => {
  "use strict";

  const STORAGE_KEY_HISTORY = "scamshield_local_history_v1";
  const STORAGE_KEY_HISTORY_OPTIN = "scamshield_history_optin_v1";
  const STORAGE_KEY_COLLAPSED = "scamshield_sidebar_collapsed_v1";
  const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
  const ALLOWED_IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/webp"]);
  const REQUEST_TIMEOUT_MS = 45000;
  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 56; // r = 56

  const FLAG_EXPLANATIONS = {
    non_https_scheme: "Uses unencrypted HTTP instead of HTTPS.",
    embedded_userinfo: "Contains username/password syntax (@) that can disguise the real host.",
    punycode_hostname: "Uses internationalized punycode (xn--), which can mimic familiar characters.",
    ip_literal_host: "Points directly to a numeric IP address rather than a registered domain name.",
    unusually_long_url: "Exceeds 120 characters, sometimes used to obscure the true destination.",
  };

  const VIEW_META = {
    dashboard: {
      title: "Dashboard",
      subtitle: "Digital fraud investigation overview and live provider readiness",
      section: "dashboard",
    },
    investigate: {
      title: "Investigation Workspace",
      subtitle: "Submit suspicious messages, URLs, or screenshots for verification",
      section: "investigate",
      mode: "message",
      heading: "New Investigation",
      desc: "Submit a suspicious message, URL, or screenshot to run through POST /api/investigate.",
    },
    message: {
      title: "Message Analyzer",
      subtitle: "Analyze SMS, email, DM, or job-offer text for fraud indicators",
      section: "investigate",
      mode: "message",
      heading: "Message Analyzer",
      desc: "Paste suspicious text to inspect claims, urgency cues, and embedded links via POST /api/investigate.",
    },
    url: {
      title: "URL Intelligence",
      subtitle: "Inspect suspicious links safely without opening or clicking them",
      section: "investigate",
      mode: "url",
      heading: "URL Intelligence",
      desc: "Submit a suspicious URL for structural inspection and verification without rendering it clickable.",
    },
    screenshot: {
      title: "Screenshot Analyzer",
      subtitle: "Preview and submit suspicious screenshots (API contract field: image)",
      section: "investigate",
      mode: "screenshot",
      heading: "Screenshot Analyzer",
      desc: "Upload a PNG, JPEG, or WebP screenshot (max 8 MB) to send as multipart/form-data to POST /api/investigate.",
    },
    identity: {
      title: "Identity Verification",
      subtitle: "Compare claimed organizations against verified external records",
      section: "identity",
    },
    evidence: {
      title: "Evidence Intelligence",
      subtitle: "Search and filter actual web evidence retrieved during investigations",
      section: "evidence",
    },
    history: {
      title: "Investigation History",
      subtitle: "Privacy-conscious, browser-local retention of completed reports",
      section: "history",
    },
    safety: {
      title: "Safety Center",
      subtitle: "Concise reference guidance on recognizing and verifying digital fraud",
      section: "safety",
    },
  };

  // Application state
  const state = {
    activeNav: "dashboard",
    inputMode: "message",
    selectedImage: null,
    previewObjectUrl: null,
    isSubmitting: false,
    abortController: null,
    elapsedTimer: null,
    latestReport: null,
    latestMeta: null,
    providerStatus: {},
    historyOptIn: readStorage(STORAGE_KEY_HISTORY_OPTIN, false) === true,
    history: loadHistory(),
  };

  // ======================================
  // DOM Helpers (Safe Rendering — NO innerHTML with untrusted data)
  // ======================================

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(attrs).forEach(([key, value]) => {
      if (value === null || value === undefined || value === false) return;
      if (key === "class") {
        node.className = value;
      } else if (key === "text") {
        node.textContent = String(value);
      } else if (key.startsWith("on") && typeof value === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (value === true) {
        node.setAttribute(key, "");
      } else {
        node.setAttribute(key, String(value));
      }
    });

    const list = Array.isArray(children) ? children : [children];
    list.forEach((child) => {
      if (child === null || child === undefined || child === false) return;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    });
    return node;
  }

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function safeHttpUrl(raw) {
    if (typeof raw !== "string" || !raw.trim()) return null;
    try {
      const parsed = new URL(raw.trim());
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed.href;
      }
    } catch {
      return null;
    }
    return null;
  }

  function extractDomain(raw) {
    try {
      return new URL(raw).hostname;
    } catch {
      return "";
    }
  }

  function formatTimestamp(iso) {
    if (!iso) return "";
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return String(iso);
    return dt.toLocaleString([], {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes)) return "";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  // ======================================
  // Local Storage Helpers
  // ======================================

  function readStorage(key, fallback) {
    try {
      const raw = window.localStorage.getItem(key);
      if (raw === null) return fallback;
      return JSON.parse(raw);
    } catch {
      return fallback;
    }
  }

  function writeStorage(key, value) {
    try {
      window.localStorage.setItem(key, JSON.stringify(value));
    } catch {
      // Storage unavailable or full — fail silently without crashing UI
    }
  }

  function loadHistory() {
    const raw = readStorage(STORAGE_KEY_HISTORY, []);
    return Array.isArray(raw) ? raw : [];
  }

  function persistHistory() {
    writeStorage(STORAGE_KEY_HISTORY, state.history);
  }

  // ======================================
  // Toast Notifications
  // ======================================

  function showToast(message, variant = "success") {
    const container = $("toast-container");
    if (!container) return;

    const toast = el("div", {
      class: `toast toast-${variant}`,
      role: variant === "error" ? "alert" : "status",
      text: message,
    });
    container.appendChild(toast);

    window.setTimeout(() => {
      toast.remove();
    }, 4500);
  }

  // ======================================
  // Navigation & Sidebar
  // ======================================

  function setSidebarCollapsed(collapsed) {
    const shell = $("app-shell");
    const btn = $("sidebar-collapse-btn");
    if (!shell) return;
    shell.classList.toggle("is-collapsed", collapsed);
    if (btn) {
      btn.setAttribute("aria-expanded", String(!collapsed));
      btn.setAttribute("aria-label", collapsed ? "Expand sidebar" : "Collapse sidebar");
      btn.title = collapsed ? "Expand sidebar" : "Collapse sidebar";
    }
    writeStorage(STORAGE_KEY_COLLAPSED, collapsed);
  }

  function setMobileMenuOpen(open) {
    const shell = $("app-shell");
    const btn = $("mobile-menu-btn");
    if (!shell) return;
    shell.classList.toggle("is-mobile-open", open);
    if (btn) {
      btn.setAttribute("aria-expanded", String(open));
    }
  }

  function navigateTo(navKey, options = {}) {
    const target = VIEW_META[navKey] ? navKey : "dashboard";
    const meta = VIEW_META[target];
    state.activeNav = target;

    // Update topbar text
    const titleEl = $("topbar-title");
    const subEl = $("topbar-subtitle");
    if (titleEl) titleEl.textContent = meta.title;
    if (subEl) subEl.textContent = meta.subtitle;

    // Toggle active nav highlight
    document.querySelectorAll(".sidebar .nav-item").forEach((btn) => {
      const isActive = btn.dataset.nav === target;
      btn.classList.toggle("is-active", isActive);
      if (isActive) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });

    // Show target view section
    document.querySelectorAll(".view").forEach((section) => {
      const match = section.dataset.view === meta.section;
      section.hidden = !match;
      section.classList.toggle("is-active", match);
    });

    // Configure investigation workspace when opened via a focused nav item
    if (meta.section === "investigate") {
      const wTitle = $("workspace-title");
      const wSub = $("workspace-sub");
      if (wTitle) wTitle.textContent = meta.heading || "New Investigation";
      if (wSub) wSub.textContent = meta.desc || "";
      if (options.mode) {
        setInputMode(options.mode);
      } else if (meta.mode) {
        setInputMode(meta.mode);
      }
      renderUrlStandalonePanel(target === "url");
    } else {
      renderUrlStandalonePanel(false);
    }

    if (target === "evidence") {
      renderEvidenceWorkspace();
    } else if (target === "identity") {
      renderIdentityView();
    } else if (target === "history") {
      renderHistoryView();
    } else if (target === "dashboard") {
      renderDashboard();
    }

    // Update hash cleanly without triggering scroll jumps
    if (options.updateHash !== false && window.location.hash !== `#${target}`) {
      try {
        window.history.replaceState(null, "", `#${target}`);
      } catch {
        window.location.hash = target;
      }
    }

    setMobileMenuOpen(false);
  }

  // ======================================
  // Input Mode & Upload Handling
  // ======================================

  function setInputMode(mode) {
    state.inputMode = mode;
    document.querySelectorAll(".mode-tab").forEach((tab) => {
      const active = tab.dataset.mode === mode;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", String(active));
    });

    const msgGroup = $("group-message");
    const urlGroup = $("group-url");
    const shotGroup = $("group-screenshot");
    const urlHint = $("url-required-hint");

    if (msgGroup) msgGroup.hidden = mode === "url";
    if (urlGroup) urlGroup.hidden = mode === "screenshot";
    if (shotGroup) shotGroup.hidden = mode === "url";

    if (urlHint) {
      urlHint.textContent =
        mode === "url" ? "Required for URL Intelligence mode" : "Optional when message text is provided";
    }

    clearFieldErrors();
  }

  function clearFieldErrors() {
    ["error-message", "error-url", "error-image"].forEach((id) => {
      const node = $(id);
      if (node) node.textContent = "";
    });
  }

  function handleSelectedFile(file) {
    const errNode = $("error-image");
    if (errNode) errNode.textContent = "";
    if (!file) return;

    if (!ALLOWED_IMAGE_TYPES.has(file.type)) {
      if (errNode) errNode.textContent = "Unsupported format. Please select a PNG, JPEG, or WebP image.";
      return;
    }
    if (file.size > MAX_IMAGE_BYTES) {
      if (errNode) errNode.textContent = `Image is too large (${formatBytes(file.size)}). Maximum allowed size is 8 MB.`;
      return;
    }

    if (state.previewObjectUrl) {
      URL.revokeObjectURL(state.previewObjectUrl);
    }
    state.selectedImage = file;
    state.previewObjectUrl = URL.createObjectURL(file);

    const prompt = $("upload-prompt");
    const preview = $("upload-preview");
    const img = $("upload-preview-img");
    const nameEl = $("upload-file-name");
    const sizeEl = $("upload-file-size");

    if (img) img.src = state.previewObjectUrl;
    if (nameEl) nameEl.textContent = file.name;
    if (sizeEl) sizeEl.textContent = formatBytes(file.size);
    if (prompt) prompt.hidden = true;
    if (preview) preview.hidden = false;
  }

  function removeSelectedImage() {
    if (state.previewObjectUrl) {
      URL.revokeObjectURL(state.previewObjectUrl);
      state.previewObjectUrl = null;
    }
    state.selectedImage = null;
    const input = $("input-image");
    if (input) input.value = "";
    const prompt = $("upload-prompt");
    const preview = $("upload-preview");
    const img = $("upload-preview-img");
    if (img) img.removeAttribute("src");
    if (prompt) prompt.hidden = false;
    if (preview) preview.hidden = true;
    const errNode = $("error-image");
    if (errNode) errNode.textContent = "";
  }

  function resetForm() {
    const form = $("investigation-form");
    if (form) form.reset();
    removeSelectedImage();
    clearFieldErrors();
    updateCharCount();
    const errPanel = $("investigation-error");
    if (errPanel) errPanel.hidden = true;
    showToast("Investigation form cleared.");
  }

  function updateCharCount() {
    const area = $("input-message");
    const counter = $("message-char-count");
    if (!area || !counter) return;
    counter.textContent = `${area.value.length.toLocaleString()} / 10,000`;
  }

  // ======================================
  // Validation
  // ======================================

  function validateForm() {
    clearFieldErrors();
    const text = ($("input-message")?.value || "").trim();
    const url = ($("input-url")?.value || "").trim();
    const image = state.selectedImage;
    let valid = true;

    if (state.inputMode === "message" && !text && !url && !image) {
      const err = $("error-message");
      if (err) err.textContent = "Enter a suspicious message, URL, or screenshot to analyze.";
      valid = false;
    }

    if (state.inputMode === "url" && !url) {
      const err = $("error-url");
      if (err) err.textContent = "Enter the suspicious URL to inspect.";
      valid = false;
    }

    if (state.inputMode === "screenshot" && !image && !text) {
      const err = $("error-image");
      if (err) err.textContent = "Upload a screenshot image (PNG, JPEG, or WebP) or enter message context.";
      valid = false;
    }

    if (url) {
      const parsed = safeHttpUrl(url);
      if (!parsed) {
        const err = $("error-url");
        if (err) err.textContent = "Enter a valid HTTP or HTTPS URL (for example: https://example.invalid/path).";
        valid = false;
      }
    }

    return { valid, text, url, image };
  }

  // ======================================
  // Health Check
  // ======================================

  async function checkHealth(manual = false) {
    const pill = $("server-status-pill");
    const pillText = $("server-status-text");
    const tsEl = $("health-timestamp");
    const countEl = $("metric-providers-count");
    const refreshBtn = $("refresh-health-btn");

    if (pill && pillText) {
      pill.dataset.state = "checking";
      pillText.textContent = "Checking API…";
    }
    if (refreshBtn) refreshBtn.disabled = true;

    try {
      const response = await fetch("/health", {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const payload = await response.json();
      state.providerStatus = payload.providers || {};

      if (pill && pillText) {
        const ok = payload.status === "ok";
        pill.dataset.state = ok ? "ok" : "error";
        pillText.textContent = ok ? "API Online" : "API Degraded";
      }

      if (tsEl && payload.timestamp) {
        const dt = new Date(payload.timestamp);
        tsEl.textContent = `Checked ${dt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}`;
      }

      const entries = Object.entries(state.providerStatus);
      const configuredCount = entries.filter(([, info]) => Boolean(info && info.configured)).length;
      if (countEl) {
        countEl.textContent = `${configuredCount}/${entries.length}`;
      }

      entries.forEach(([name, info]) => {
        const row = document.querySelector(`[data-provider="${name}"]`);
        if (!row) return;
        const badge = row.querySelector('[data-role="badge"]');
        if (!badge) return;
        const configured = Boolean(info && info.configured);
        badge.textContent = configured ? "Configured" : "Not Configured";
        badge.classList.toggle("badge-success", configured);
        badge.classList.toggle("badge-warning", !configured);
      });

      if (manual) {
        showToast("Health check updated.");
      }
    } catch (err) {
      if (pill && pillText) {
        pill.dataset.state = "error";
        pillText.textContent = "API Unreachable";
      }
      if (tsEl) {
        tsEl.textContent = err instanceof Error ? err.message : "Health check failed";
      }
      if (manual) {
        showToast("Unable to reach /health endpoint.", "error");
      }
    } finally {
      if (refreshBtn) refreshBtn.disabled = false;
    }
  }

  // ======================================
  // Submit Investigation (POST /api/investigate)
  // ======================================

  function setLoadingState(loading) {
    state.isSubmitting = loading;
    const analyzeBtn = $("analyze-btn");
    const analyzeLabel = $("analyze-btn-label");
    const resetBtn = $("reset-form-btn");
    const loadingPanel = $("investigation-loading");
    const elapsedEl = $("loading-elapsed");

    if (analyzeBtn) analyzeBtn.disabled = loading;
    if (resetBtn) resetBtn.disabled = loading;
    if (analyzeLabel) analyzeLabel.textContent = loading ? "Analyzing…" : "Analyze Submission";
    if (loadingPanel) loadingPanel.hidden = !loading;

    if (state.elapsedTimer) {
      window.clearInterval(state.elapsedTimer);
      state.elapsedTimer = null;
    }

    if (loading) {
      const started = Date.now();
      if (elapsedEl) elapsedEl.textContent = "0s";
      state.elapsedTimer = window.setInterval(() => {
        const secs = Math.floor((Date.now() - started) / 1000);
        if (elapsedEl) elapsedEl.textContent = `${secs}s`;
      }, 1000);
    }
  }

  function showInvestigationError({ title, code, message, meta, critical = false }) {
    const panel = $("investigation-error");
    const titleEl = $("error-panel-title");
    const codeEl = $("error-panel-code");
    const msgEl = $("error-panel-message");
    const metaEl = $("error-panel-meta");
    const reportWrap = $("investigation-report");

    if (reportWrap) reportWrap.hidden = true;
    if (!panel) return;

    panel.classList.toggle("is-critical", critical);
    if (titleEl) titleEl.textContent = title;
    if (codeEl) {
      codeEl.textContent = code || "";
      codeEl.hidden = !code;
    }
    if (msgEl) msgEl.textContent = message;
    if (metaEl) metaEl.textContent = meta || "";

    panel.hidden = false;
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function submitInvestigation(event) {
    event.preventDefault();
    if (state.isSubmitting) return;

    const { valid, text, url, image } = validateForm();
    if (!valid) {
      showToast("Please fix the highlighted input fields.", "warning");
      return;
    }

    const deepResearch = Boolean($("toggle-deep-research")?.checked);
    const errPanel = $("investigation-error");
    const reportWrap = $("investigation-report");
    if (errPanel) errPanel.hidden = true;
    if (reportWrap) reportWrap.hidden = true;

    const controller = new AbortController();
    state.abortController = controller;
    let timedOut = false;
    const timeoutId = window.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, REQUEST_TIMEOUT_MS);

    setLoadingState(true);

    try {
      let fetchOptions;
      if (image) {
        const formData = new FormData();
        if (text) formData.append("text", text);
        if (url) formData.append("url", url);
        formData.append("deep_research", String(deepResearch));
        formData.append("image", image);
        fetchOptions = {
          method: "POST",
          headers: { Accept: "application/json" },
          body: formData,
          signal: controller.signal,
        };
      } else {
        const body = { deep_research: deepResearch };
        if (text) body.text = text;
        if (url) body.url = url;
        fetchOptions = {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify(body),
          signal: controller.signal,
        };
      }

      const response = await fetch("/api/investigate", fetchOptions);
      let payload = null;
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        payload = await response.json();
      }

      if (!response.ok) {
        const errCode = payload?.error?.code || `http_${response.status}`;
        const errMsg = payload?.error?.message || `Server returned HTTP ${response.status}.`;
        handleApiError(response.status, errCode, errMsg);
        return;
      }

      // Render real backend response
      const inputType = image ? "Screenshot" : state.inputMode === "url" ? "URL" : "Message";
      const meta = {
        id: payload?.investigation_id || payload?.id || `inv-${Date.now()}`,
        timestamp: payload?.timestamp || new Date().toISOString(),
        inputType,
        deepResearch,
      };

      state.latestReport = payload;
      state.latestMeta = meta;
      renderInvestigationReport(payload, meta);
      updateEvidenceNavCount();
      renderUrlStandalonePanel(state.activeNav === "url");

      // Record in local browser history only if opt-in is enabled (NO raw message text or images stored)
      if (state.historyOptIn) {
        saveReportToHistory(payload, meta);
      }

      showToast(
        payload?.status === "partial"
          ? "Partial investigation report received."
          : "Investigation report ready.",
        payload?.status === "partial" ? "warning" : "success"
      );
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        if (timedOut) {
          showInvestigationError({
            title: "Request Timed Out",
            code: "timeout",
            message: `The backend did not respond within ${REQUEST_TIMEOUT_MS / 1000} seconds.`,
            meta: "You can retry or simplify the submitted input.",
            critical: true,
          });
        } else {
          showToast("Investigation request canceled.", "warning");
        }
      } else {
        showInvestigationError({
          title: "Network Error",
          code: "network_error",
          message: "Could not reach POST /api/investigate. Verify that the Flask server is running and try again.",
          meta: err instanceof Error ? err.message : "",
          critical: true,
        });
      }
    } finally {
      window.clearTimeout(timeoutId);
      state.abortController = null;
      setLoadingState(false);
    }
  }

  function handleApiError(status, code, message) {
    const endpointMetric = $("metric-endpoint-status");

    if (status === 501 || code === "not_implemented") {
      if (endpointMetric) endpointMetric.textContent = "HTTP 501 (Not Wired)";
      const configured = Object.entries(state.providerStatus)
        .filter(([, info]) => Boolean(info && info.configured))
        .map(([name]) => name);
      const providerNote = configured.length
        ? `Provider keys detected in /health: ${configured.join(", ")}. The backend endpoint POST /api/investigate currently remains at its documented 501 foundation contract.`
        : "No provider keys are configured yet in /health. The backend returns HTTP 501 rather than simulated results.";

      showInvestigationError({
        title: "Live Investigation Not Yet Enabled",
        code: `HTTP 501 · ${code}`,
        message,
        meta: providerNote,
        critical: false,
      });
      return;
    }

    if (status === 503 || code === "service_not_configured") {
      showInvestigationError({
        title: "Required API Provider Not Configured",
        code: `HTTP 503 · ${code}`,
        message,
        meta: "Check GEMINI_API_KEY, YDC_API_KEY, and TAVILY_API_KEY in the server .env file and refresh /health.",
        critical: false,
      });
      return;
    }

    if (status === 429) {
      showInvestigationError({
        title: "API Rate or Quota Limit Reached",
        code: `HTTP 429 · ${code}`,
        message,
        meta: "Wait before retrying or verify external provider quota limits.",
        critical: true,
      });
      return;
    }

    if (status === 400 || code === "invalid_request") {
      showInvestigationError({
        title: "Invalid Investigation Request",
        code: `HTTP 400 · ${code}`,
        message,
        meta: "Review your message, URL, or screenshot attachment and submit again.",
        critical: false,
      });
      return;
    }

    showInvestigationError({
      title: "Investigation Failed",
      code: `HTTP ${status} · ${code}`,
      message,
      meta: "No fabricated AI results were substituted.",
      critical: true,
    });
  }

  // ======================================
  // Render Investigation Report (Sections A–H)
  // ======================================

  function normalizeRiskLevel(level) {
    const upper = String(level || "UNKNOWN").toUpperCase();
    if (["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN", "INCONCLUSIVE"].includes(upper)) {
      return upper;
    }
    return "UNKNOWN";
  }

  function riskBadgeClass(level) {
    if (level === "HIGH" || level === "CRITICAL") return "badge-danger";
    if (level === "MEDIUM") return "badge-warning";
    if (level === "LOW") return "badge-success";
    return "badge-neutral";
  }

  function riskStrokeColor(level) {
    if (level === "HIGH" || level === "CRITICAL") return "#EF4444";
    if (level === "MEDIUM") return "#F59E0B";
    if (level === "LOW") return "#10B981";
    return "#71717A";
  }

  function renderInvestigationReport(report, meta) {
    const wrap = $("investigation-report");
    if (!wrap) return;

    const status = String(report?.status || "completed");
    const statusBadge = $("report-status-badge");
    if (statusBadge) {
      statusBadge.textContent = status.replace(/_/g, " ").toUpperCase();
      statusBadge.className = `badge ${status === "partial" ? "badge-warning" : status === "completed" ? "badge-success" : "badge-neutral"}`;
    }

    const heading = $("report-heading");
    if (heading) {
      heading.textContent = `${meta?.inputType || "Content"} Investigation Report`;
    }
    const ts = $("report-timestamp");
    if (ts) {
      ts.textContent = `Generated ${formatTimestamp(meta?.timestamp)}${meta?.deepResearch ? " · Deep Research requested" : ""}`;
    }

    // Optional backend-reported stages
    const stagesEl = $("backend-stages-container");
    const stages = report?.metadata?.stages;
    if (stagesEl && Array.isArray(stages) && stages.length > 0) {
      clearNode(stagesEl);
      stagesEl.hidden = false;
      stages.forEach((s) => {
        stagesEl.appendChild(el("div", { class: "muted", text: `${s.name || s.stage}: ${s.status || "done"}` }));
      });
    } else if (stagesEl) {
      stagesEl.hidden = true;
    }

    // A. Risk Assessment
    const risk = report?.risk || {};
    const level = normalizeRiskLevel(risk.level);
    const hasNumericScore = typeof risk.score === "number" && Number.isFinite(risk.score);
    const clampedScore = hasNumericScore ? Math.max(0, Math.min(100, Math.round(risk.score))) : null;

    const arc = $("risk-gauge-arc");
    const gVal = $("risk-gauge-value");
    const gLbl = $("risk-gauge-label");
    if (arc) {
      const offset = hasNumericScore
        ? GAUGE_CIRCUMFERENCE * (1 - clampedScore / 100)
        : GAUGE_CIRCUMFERENCE;
      arc.setAttribute("stroke", riskStrokeColor(level));
      arc.setAttribute("stroke-dashoffset", String(offset));
    }
    if (gVal) gVal.textContent = hasNumericScore ? String(clampedScore) : "—";
    if (gLbl) gLbl.textContent = level;

    const catBadge = $("risk-category-badge");
    if (catBadge) {
      catBadge.textContent = level;
      catBadge.className = `badge ${riskBadgeClass(level)}`;
    }
    const verdictText = $("risk-verdict-text");
    if (verdictText) {
      verdictText.textContent = risk.verdict ? `Verdict: ${String(risk.verdict).replace(/_/g, " ")}` : "";
    }
    const summaryText = $("risk-summary-text");
    if (summaryText) {
      summaryText.textContent =
        report?.summary ||
        "Assessment inconclusive: no summary was returned by the backend.";
    }
    const reasonsList = $("risk-reasons-list");
    if (reasonsList) {
      clearNode(reasonsList);
      const reasons = Array.isArray(risk.reasons) ? risk.reasons : [];
      if (reasons.length === 0) {
        reasonsList.appendChild(el("li", { text: "No scoring rationale was provided." }));
      } else {
        reasons.forEach((reason) => {
          reasonsList.appendChild(el("li", { text: String(reason) }));
        });
      }
    }

    // B. Detected Warning Signs
    const warningsBox = $("warning-signs-content");
    if (warningsBox) {
      clearNode(warningsBox);
      const warnings = report?.red_flags || report?.warning_signs || [];
      if (!Array.isArray(warnings) || warnings.length === 0) {
        warningsBox.appendChild(el("p", { class: "muted", text: "No specific warning signs were reported." }));
      } else {
        warnings.forEach((item) => {
          if (typeof item === "string") {
            warningsBox.appendChild(el("div", { class: "detail-card" }, [el("p", { text: item })]));
            return;
          }
          const sev = String(item.severity || "").toUpperCase();
          warningsBox.appendChild(
            el("div", { class: "detail-card" }, [
              el("div", { class: "detail-card-head" }, [
                el("span", { class: "detail-card-title", text: item.title || item.indicator || "Warning sign" }),
                sev ? el("span", { class: `badge ${riskBadgeClass(sev)}`, text: sev }) : null,
              ]),
              item.observation ? el("p", { text: `Observation: ${item.observation}` }) : null,
              item.explanation ? el("p", { text: item.explanation }) : null,
            ])
          );
        });
      }
    }

    // C. Extracted Claims
    const claimsBox = $("claims-content");
    if (claimsBox) {
      clearNode(claimsBox);
      const claims = Array.isArray(report?.claims)
        ? report.claims
        : report?.extracted_claims
          ? Array.isArray(report.extracted_claims)
            ? report.extracted_claims
            : [report.extracted_claims]
          : [];
      if (claims.length === 0) {
        claimsBox.appendChild(el("p", { class: "muted", text: "No structured claims were extracted in this response." }));
      } else {
        claims.forEach((claim) => {
          if (typeof claim === "string") {
            claimsBox.appendChild(el("div", { class: "detail-card" }, [el("p", { text: claim })]));
            return;
          }
          const claimStatus = String(claim.verification_status || claim.status || "unverified");
          const claimBadge =
            claimStatus.toLowerCase().includes("support") || claimStatus.toLowerCase().includes("verified")
              ? "badge-success"
              : claimStatus.toLowerCase().includes("conflict") || claimStatus.toLowerCase().includes("contradict")
                ? "badge-danger"
                : "badge-warning";
          const card = el("div", { class: "detail-card" }, [
            el("div", { class: "detail-card-head" }, [
              el("span", { class: "detail-card-title", text: claim.organization || claim.company || claim.title || "Extracted Claim" }),
              el("span", { class: `badge ${claimBadge}`, text: claimStatus }),
            ]),
            claim.offer_or_request ? el("p", { text: `Offer / Request: ${claim.offer_or_request}` }) : null,
            claim.payment_demand ? el("p", { text: `Payment Demand: ${claim.payment_demand}` }) : null,
            claim.text ? el("p", { text: claim.text }) : null,
          ]);
          if (Array.isArray(claim.urls) && claim.urls.length > 0) {
            claim.urls.forEach((u) => {
              card.appendChild(el("span", { class: "mono-url", text: String(u) }));
            });
          }
          claimsBox.appendChild(card);
        });
      }
    }

    // D. Live Evidence
    const evBox = $("report-evidence-content");
    if (evBox) {
      clearNode(evBox);
      const evidence = getReportEvidence(report);
      if (evidence.length === 0) {
        evBox.appendChild(el("p", { class: "muted", text: "No live web evidence sources were returned for this investigation." }));
      } else {
        evidence.forEach((item) => evBox.appendChild(buildEvidenceCard(item)));
      }
    }

    // E. Identity Verification
    const idBox = $("report-identity-content");
    if (idBox) {
      clearNode(idBox);
      renderIdentityObject(idBox, report?.identity_verification || report?.identity);
    }

    // F. URL Intelligence (STRICTLY non-clickable plain monospace text)
    const urlBox = $("report-urls-content");
    if (urlBox) {
      clearNode(urlBox);
      renderUrlFindings(urlBox, report?.url_findings);
    }

    // G. Recommended Actions
    const recList = $("report-recommendations-list");
    if (recList) {
      clearNode(recList);
      const recs = Array.isArray(report?.recommendations) ? report.recommendations : [];
      if (recs.length === 0) {
        recList.appendChild(el("li", { text: "Do not click suspicious links or share credentials until independently verified." }));
      } else {
        recs.forEach((r) => recList.appendChild(el("li", { text: String(r) })));
      }
    }

    // H. Limitations
    const limList = $("report-limitations-list");
    if (limList) {
      clearNode(limList);
      const limits = [];
      if (Array.isArray(report?.limitations)) limits.push(...report.limitations);
      if (Array.isArray(report?.metadata?.errors)) {
        report.metadata.errors.forEach((e) => {
          limits.push(typeof e === "string" ? e : e.message || JSON.stringify(e));
        });
      }
      if (status === "partial") {
        limits.push("This is a partial assessment; one or more verification providers did not complete.");
      }
      if (limits.length === 0) {
        limList.appendChild(el("li", { text: "No explicit limitations or provider errors were reported by the backend." }));
      } else {
        limits.forEach((l) => limList.appendChild(el("li", { text: String(l) })));
      }
    }

    wrap.hidden = false;
    wrap.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function renderUrlFindings(container, findings) {
    if (!Array.isArray(findings) || findings.length === 0) {
      container.appendChild(el("p", { class: "muted", text: "No URL structural findings were returned." }));
      return;
    }

    findings.forEach((item) => {
      const flags = Array.isArray(item.structural_flags) ? item.structural_flags : [];
      const card = el("div", { class: "detail-card" }, [
        el("div", { class: "detail-card-head" }, [
          el("span", { class: "detail-card-title", text: item.host || "URL Finding" }),
          el("span", {
            class: `badge ${item.is_https ? "badge-success" : "badge-warning"}`,
            text: item.is_https ? "HTTPS" : String(item.scheme || "NON-HTTPS").toUpperCase(),
          }),
        ]),
        // Strictly non-clickable text element
        el("span", { class: "mono-url", text: String(item.url || "") }),
      ]);

      if (flags.length > 0) {
        const flagRow = el("div", { class: "flag-row" });
        flags.forEach((flag) => {
          flagRow.appendChild(
            el("span", {
              class: "badge badge-warning",
              title: FLAG_EXPLANATIONS[flag] || flag,
              text: flag.replace(/_/g, " "),
            })
          );
        });
        card.appendChild(flagRow);

        const expList = el("ul", { class: "clean-list" });
        expList.style.marginTop = "8px";
        flags.forEach((flag) => {
          if (FLAG_EXPLANATIONS[flag]) {
            expList.appendChild(el("li", { text: FLAG_EXPLANATIONS[flag] }));
          }
        });
        if (expList.childNodes.length > 0) card.appendChild(expList);
      } else {
        card.appendChild(el("p", { text: "No syntactic structural flags detected." }));
      }
      container.appendChild(card);
    });
  }

  function renderUrlStandalonePanel(show) {
    const panel = $("url-intel-summary-panel");
    const box = $("url-intel-standalone-content");
    if (!panel || !box) return;
    if (!show || !state.latestReport || !Array.isArray(state.latestReport.url_findings)) {
      panel.hidden = true;
      return;
    }
    clearNode(box);
    renderUrlFindings(box, state.latestReport.url_findings);
    panel.hidden = false;
  }

  function renderIdentityObject(container, identity) {
    if (!identity || (typeof identity === "object" && Object.keys(identity).length === 0)) {
      container.appendChild(el("p", { class: "muted", text: "No identity verification data was returned for this investigation." }));
      return;
    }

    const blocks = [
      ["Claimed Identity", identity.claimed_identity || identity.claimed],
      ["Official Information Found", identity.official_info || identity.official_information],
      ["Supporting Evidence", identity.supporting_evidence],
      ["Conflicting Information", identity.conflicting_information || identity.conflicts],
      ["Unverified Claims", identity.unverified_claims],
    ];

    const stack = el("div", { class: "stack-list" });
    blocks.forEach(([label, value]) => {
      if (!value || (Array.isArray(value) && value.length === 0)) return;
      const card = el("div", { class: "detail-card" }, [
        el("div", { class: "detail-card-head" }, [el("span", { class: "detail-card-title", text: label })]),
      ]);
      if (Array.isArray(value)) {
        const list = el("ul", { class: "clean-list" });
        value.forEach((v) => list.appendChild(el("li", { text: typeof v === "string" ? v : JSON.stringify(v) })));
        card.appendChild(list);
      } else {
        card.appendChild(el("p", { text: String(value) }));
      }
      stack.appendChild(card);
    });

    if (stack.childNodes.length === 0) {
      container.appendChild(el("p", { class: "muted", text: "Identity verification returned no populated details." }));
    } else {
      container.appendChild(stack);
    }
  }

  function renderIdentityView() {
    const container = $("identity-view-content");
    if (!container) return;
    if (!state.latestReport) return;

    clearNode(container);
    const identity = state.latestReport.identity_verification || state.latestReport.identity;
    if (!identity) {
      container.appendChild(
        el("div", { class: "empty-state" }, [
          el("h4", { text: "No identity findings in latest report" }),
          el("p", { text: "The most recent investigation response did not include identity verification records." }),
          el("button", { class: "btn btn-primary btn-sm", type: "button", text: "New Investigation", onClick: () => navigateTo("investigate") }),
        ])
      );
      return;
    }
    renderIdentityObject(container, identity);
  }

  // ======================================
  // Evidence Intelligence & Filters
  // ======================================

  function getReportEvidence(report) {
    return Array.isArray(report?.evidence) ? report.evidence : [];
  }

  function normalizeStance(raw) {
    const value = String(raw || "unverified").toLowerCase();
    if (value.includes("support")) return "supporting";
    if (value.includes("conflict") || value.includes("contradict")) return "conflicting";
    return "unverified";
  }

  function updateEvidenceNavCount() {
    const badge = $("nav-evidence-count");
    if (!badge) return;
    const count = getReportEvidence(state.latestReport).length;
    badge.textContent = String(count);
    badge.hidden = count === 0;
  }

  function buildEvidenceCard(item) {
    const stance = normalizeStance(item.status || item.stance || item.relationship);
    const stanceBadge =
      stance === "supporting" ? "badge-success" : stance === "conflicting" ? "badge-danger" : "badge-neutral";
    const domain = item.domain || extractDomain(item.url);
    const href = safeHttpUrl(item.url);
    const detailsPanel = el("div", { class: "evidence-details-panel", hidden: true }, [
      item.id ? el("div", { text: `Evidence ID: ${item.id}` }) : null,
      item.associated_claim || item.claim ? el("div", { text: `Associated claim: ${item.associated_claim || item.claim}` }) : null,
      item.category ? el("div", { text: `Category: ${item.category}` }) : null,
      item.retrieved_at || item.timestamp ? el("div", { text: `Retrieved: ${formatTimestamp(item.retrieved_at || item.timestamp)}` }) : null,
      item.relevance_note ? el("div", { text: `Relevance note: ${item.relevance_note}` }) : null,
    ]);

    const toggleBtn = el("button", {
      type: "button",
      class: "btn btn-ghost btn-sm evidence-details-toggle",
      "aria-expanded": "false",
      text: "Show details",
      onClick: () => {
        const nextHidden = !detailsPanel.hidden;
        detailsPanel.hidden = nextHidden;
        toggleBtn.setAttribute("aria-expanded", String(!nextHidden));
        toggleBtn.textContent = nextHidden ? "Show details" : "Hide details";
      },
    });

    const card = el("article", { class: "evidence-card" }, [
      el("div", { class: "evidence-card-top" }, [
        el("div", {}, [
          el("h4", { class: "evidence-title", text: item.title || domain || "External Evidence Source" }),
          el("div", { class: "evidence-meta" }, [
            domain ? el("span", { text: domain }) : null,
            item.provider ? el("span", { text: `Provider: ${item.provider}` }) : null,
            item.retrieved_at || item.timestamp ? el("span", { text: formatTimestamp(item.retrieved_at || item.timestamp) }) : null,
            item.id ? el("span", { text: `ID: ${item.id}` }) : null,
          ]),
        ]),
        el("span", { class: `badge ${stanceBadge}`, text: stance.toUpperCase() }),
      ]),
      item.snippet ? el("p", { class: "evidence-excerpt", text: item.snippet }) : null,
      href
        ? el("div", { style: "margin-top:8px;" }, [
            el("a", {
              href,
              target: "_blank",
              rel: "noopener noreferrer",
              text: "Open verified source link",
            }),
          ])
        : null,
      toggleBtn,
      detailsPanel,
    ]);

    return card;
  }

  function populateEvidenceFilterOptions(evidence) {
    const providerSelect = $("evidence-filter-provider");
    const categorySelect = $("evidence-filter-category");
    if (providerSelect) {
      const current = providerSelect.value;
      clearNode(providerSelect);
      providerSelect.appendChild(el("option", { value: "all", text: "All providers" }));
      const providers = [...new Set(evidence.map((e) => e.provider).filter(Boolean))];
      providers.forEach((p) => providerSelect.appendChild(el("option", { value: p, text: String(p) })));
      if (providers.includes(current)) providerSelect.value = current;
    }
    if (categorySelect) {
      const current = categorySelect.value;
      clearNode(categorySelect);
      categorySelect.appendChild(el("option", { value: "all", text: "All categories" }));
      const cats = [...new Set(evidence.map((e) => e.category).filter(Boolean))];
      cats.forEach((c) => categorySelect.appendChild(el("option", { value: c, text: String(c) })));
      if (cats.includes(current)) categorySelect.value = current;
    }
  }

  function renderEvidenceWorkspace() {
    const container = $("evidence-workspace-content");
    const label = $("evidence-count-label");
    if (!container) return;

    const evidence = getReportEvidence(state.latestReport);
    populateEvidenceFilterOptions(evidence);

    if (evidence.length === 0) {
      if (label) label.textContent = "0 sources";
      clearNode(container);
      container.appendChild(
        el("div", { class: "empty-state" }, [
          el("h4", { text: "No live evidence collected" }),
          el("p", { text: "ScamShield AI never displays placeholder citations. Run an investigation with live backend evidence retrieval to explore verified sources here." }),
          el("button", { class: "btn btn-primary btn-sm", type: "button", text: "Start New Investigation", onClick: () => navigateTo("investigate") }),
        ])
      );
      return;
    }

    const q = ($("evidence-search")?.value || "").trim().toLowerCase();
    const stanceFilter = $("evidence-filter-stance")?.value || "all";
    const providerFilter = $("evidence-filter-provider")?.value || "all";
    const categoryFilter = $("evidence-filter-category")?.value || "all";

    const filtered = evidence.filter((item) => {
      if (stanceFilter !== "all" && normalizeStance(item.status || item.stance || item.relationship) !== stanceFilter) {
        return false;
      }
      if (providerFilter !== "all" && String(item.provider || "") !== providerFilter) {
        return false;
      }
      if (categoryFilter !== "all" && String(item.category || "") !== categoryFilter) {
        return false;
      }
      if (q) {
        const hay = [item.title, item.url, item.domain, item.snippet, item.associated_claim, item.claim, item.id]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (label) {
      label.textContent = `${filtered.length} of ${evidence.length} source${evidence.length === 1 ? "" : "s"}`;
    }

    clearNode(container);
    if (filtered.length === 0) {
      container.appendChild(
        el("div", { class: "empty-state empty-state-compact" }, [
          el("p", { text: "No evidence sources match the current filters." }),
        ])
      );
      return;
    }
    const list = el("div", { class: "evidence-cards" });
    filtered.forEach((item) => list.appendChild(buildEvidenceCard(item)));
    container.appendChild(list);
  }

  // ======================================
  // Privacy-Conscious Local History & Dashboard Metrics
  // ======================================

  function saveReportToHistory(report, meta) {
    // Store non-sensitive report metadata and structured result only (never raw pasted text or image bytes)
    const entry = {
      id: meta.id,
      timestamp: meta.timestamp,
      inputType: meta.inputType,
      category: report?.category || "General",
      riskLevel: normalizeRiskLevel(report?.risk?.level),
      riskScore: typeof report?.risk?.score === "number" ? report.risk.score : null,
      report,
    };
    state.history = [entry, ...state.history.filter((h) => h.id !== entry.id)].slice(0, 50);
    persistHistory();
    renderDashboard();
    renderHistoryView();
  }

  function deleteHistoryItem(id) {
    state.history = state.history.filter((h) => h.id !== id);
    persistHistory();
    renderDashboard();
    renderHistoryView();
    showToast("Investigation removed from local history.");
  }

  function clearAllHistory() {
    state.history = [];
    persistHistory();
    renderDashboard();
    renderHistoryView();
    showToast("Local investigation history cleared.");
  }

  function renderHistoryView() {
    const container = $("history-content");
    const clearBtn = $("clear-history-btn");
    const optInToggle = $("toggle-local-history");
    if (optInToggle) optInToggle.checked = state.historyOptIn;
    if (clearBtn) clearBtn.disabled = state.history.length === 0;
    if (!container) return;

    clearNode(container);
    if (state.history.length === 0) {
      container.appendChild(
        el("div", { class: "empty-state" }, [
          el("h4", { text: "No retained investigations" }),
          el("p", {
            text: state.historyOptIn
              ? "Local history is enabled. Completed investigation reports will appear here."
              : "Enable Save locally above if you want completed report summaries retained in this browser.",
          }),
        ])
      );
      return;
    }

    const tbody = el("tbody");
    state.history.forEach((entry) => {
      const level = normalizeRiskLevel(entry.riskLevel);
      tbody.appendChild(
        el("tr", {}, [
          el("td", { text: formatTimestamp(entry.timestamp) }),
          el("td", { text: entry.inputType || "—" }),
          el("td", { text: entry.category || "General" }),
          el("td", {}, [
            el("span", {
              class: `badge ${riskBadgeClass(level)}`,
              text: entry.riskScore !== null ? `${level} (${entry.riskScore})` : level,
            }),
          ]),
          el("td", { class: "history-actions-cell" }, [
            el("button", {
              type: "button",
              class: "btn btn-secondary btn-sm",
              text: "View Report",
              onClick: () => {
                state.latestReport = entry.report;
                state.latestMeta = {
                  id: entry.id,
                  timestamp: entry.timestamp,
                  inputType: entry.inputType,
                };
                navigateTo("investigate");
                renderInvestigationReport(entry.report, state.latestMeta);
                updateEvidenceNavCount();
              },
            }),
            el("button", {
              type: "button",
              class: "btn btn-danger-ghost btn-sm",
              text: "Delete",
              onClick: () => deleteHistoryItem(entry.id),
            }),
          ]),
        ])
      );
    });

    container.appendChild(
      el("div", { class: "history-table-wrap" }, [
        el("table", { class: "history-table" }, [
          el("thead", {}, [
            el("tr", {}, [
              el("th", { text: "Date" }),
              el("th", { text: "Input Type" }),
              el("th", { text: "Category" }),
              el("th", { text: "Risk Assessment" }),
              el("th", { text: "Actions" }),
            ]),
          ]),
          tbody,
        ]),
      ])
    );
  }

  function renderDashboard() {
    const total = state.history.length;
    const highCount = state.history.filter(
      (h) => h.riskLevel === "HIGH" || h.riskLevel === "CRITICAL"
    ).length;

    const totalEl = $("metric-total-count");
    const totalNote = $("metric-total-note");
    const highEl = $("metric-high-count");
    if (totalEl) totalEl.textContent = String(total);
    if (totalNote) {
      totalNote.textContent = total === 0 ? "No saved local investigations" : "Retained in local browser history";
    }
    if (highEl) {
      highEl.textContent = String(highCount);
      highEl.classList.toggle("has-risk", highCount > 0);
    }

    // Recent list
    const recentEl = $("dashboard-recent-list");
    if (recentEl) {
      clearNode(recentEl);
      if (total === 0) {
        recentEl.appendChild(
          el("div", { class: "empty-state" }, [
            el("h4", { text: "No investigations yet" }),
            el("p", { text: "Completed investigations will appear here automatically when local history is enabled." }),
            el("button", {
              type: "button",
              class: "btn btn-secondary btn-sm",
              text: "Start New Investigation",
              onClick: () => navigateTo("investigate"),
            }),
          ])
        );
      } else {
        state.history.slice(0, 5).forEach((entry) => {
          const level = normalizeRiskLevel(entry.riskLevel);
          recentEl.appendChild(
            el("div", { class: "provider-row" }, [
              el("div", { class: "provider-row-main" }, [
                el("div", { class: "provider-row-title", text: `${entry.inputType} Investigation` }),
                el("div", { class: "provider-row-desc", text: `${formatTimestamp(entry.timestamp)} · ${entry.category || "General"}` }),
              ]),
              el("span", { class: `badge ${riskBadgeClass(level)}`, text: level }),
            ])
          );
        });
      }
    }

    // Risk distribution
    const distEl = $("dashboard-risk-distribution");
    if (distEl) {
      clearNode(distEl);
      if (total === 0) {
        distEl.appendChild(
          el("div", { class: "empty-state empty-state-compact" }, [
            el("p", { text: "Insufficient data. No completed investigations have been recorded in this browser." }),
          ])
        );
      } else {
        const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
        state.history.forEach((h) => {
          const lvl = normalizeRiskLevel(h.riskLevel);
          counts[lvl in counts ? lvl : "UNKNOWN"] += 1;
        });
        const bars = el("div", { class: "distribution-bars" });
        Object.entries(counts).forEach(([lvl, count]) => {
          const pct = Math.round((count / total) * 100);
          bars.appendChild(
            el("div", { class: "dist-row" }, [
              el("span", { class: "muted", text: lvl }),
              el("div", { class: "dist-track" }, [
                el("div", {
                  class: `dist-fill level-${lvl.toLowerCase()}`,
                  style: `width:${pct}%`,
                }),
              ]),
              el("span", { class: "dist-count", text: String(count) }),
            ])
          );
        });
        distEl.appendChild(bars);
      }
    }
  }

  // ======================================
  // Event Wiring & Boot
  // ======================================

  function bindEvents() {
    // Nav items & CTA links
    document.querySelectorAll("[data-nav]").forEach((node) => {
      node.addEventListener("click", (e) => {
        if (node.tagName === "A") e.preventDefault();
        navigateTo(node.dataset.nav);
      });
    });

    // Sidebar collapse & mobile drawer
    $("sidebar-collapse-btn")?.addEventListener("click", () => {
      const collapsed = $("app-shell")?.classList.contains("is-collapsed");
      setSidebarCollapsed(!collapsed);
    });
    $("mobile-menu-btn")?.addEventListener("click", () => {
      const open = $("app-shell")?.classList.contains("is-mobile-open");
      setMobileMenuOpen(!open);
    });
    $("sidebar-backdrop")?.addEventListener("click", () => setMobileMenuOpen(false));

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        setMobileMenuOpen(false);
      }
    });

    // Mode tabs
    document.querySelectorAll(".mode-tab").forEach((tab) => {
      tab.addEventListener("click", () => setInputMode(tab.dataset.mode));
    });

    // Message char count
    $("input-message")?.addEventListener("input", updateCharCount);

    // Upload zone click, keyboard, drag & drop
    const zone = $("upload-zone");
    const fileInput = $("input-image");
    if (zone && fileInput) {
      zone.addEventListener("click", (e) => {
        if (e.target.closest("#remove-image-btn")) return;
        fileInput.click();
      });
      zone.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          fileInput.click();
        }
      });
      zone.addEventListener("dragover", (e) => {
        e.preventDefault();
        zone.classList.add("is-dragover");
      });
      zone.addEventListener("dragleave", () => zone.classList.remove("is-dragover"));
      zone.addEventListener("drop", (e) => {
        e.preventDefault();
        zone.classList.remove("is-dragover");
        const dropped = e.dataTransfer?.files?.[0];
        if (dropped) handleSelectedFile(dropped);
      });
      fileInput.addEventListener("change", () => {
        const picked = fileInput.files?.[0];
        if (picked) handleSelectedFile(picked);
      });
    }
    $("remove-image-btn")?.addEventListener("click", (e) => {
      e.stopPropagation();
      removeSelectedImage();
    });

    // Form submit, reset, cancel, retry, print
    $("investigation-form")?.addEventListener("submit", submitInvestigation);
    $("reset-form-btn")?.addEventListener("click", resetForm);
    $("cancel-request-btn")?.addEventListener("click", () => {
      state.abortController?.abort();
    });
    $("error-retry-btn")?.addEventListener("click", () => {
      const form = $("investigation-form");
      if (form) form.requestSubmit();
    });
    $("print-report-btn")?.addEventListener("click", () => window.print());

    // Health refresh
    $("refresh-health-btn")?.addEventListener("click", () => checkHealth(true));

    // Evidence filters
    ["evidence-search", "evidence-filter-stance", "evidence-filter-provider", "evidence-filter-category"].forEach(
      (id) => {
        $(id)?.addEventListener("input", renderEvidenceWorkspace);
        $(id)?.addEventListener("change", renderEvidenceWorkspace);
      }
    );
    $("evidence-reset-filters-btn")?.addEventListener("click", () => {
      if ($("evidence-search")) $("evidence-search").value = "";
      if ($("evidence-filter-stance")) $("evidence-filter-stance").value = "all";
      if ($("evidence-filter-provider")) $("evidence-filter-provider").value = "all";
      if ($("evidence-filter-category")) $("evidence-filter-category").value = "all";
      renderEvidenceWorkspace();
    });

    // Local history opt-in & clear
    $("toggle-local-history")?.addEventListener("change", (e) => {
      state.historyOptIn = Boolean(e.target.checked);
      writeStorage(STORAGE_KEY_HISTORY_OPTIN, state.historyOptIn);
      showToast(
        state.historyOptIn
          ? "Local browser history enabled."
          : "Local browser history disabled. New reports will not be retained."
      );
      renderHistoryView();
    });
    $("clear-history-btn")?.addEventListener("click", clearAllHistory);

    // Hash routing sync
    window.addEventListener("hashchange", () => {
      const key = window.location.hash.replace(/^#/, "");
      if (VIEW_META[key] && key !== state.activeNav) {
        navigateTo(key, { updateHash: false });
      }
    });
  }

  function init() {
    if (readStorage(STORAGE_KEY_COLLAPSED, false) === true) {
      setSidebarCollapsed(true);
    }
    bindEvents();
    updateCharCount();
    renderDashboard();
    renderHistoryView();

    const initialHash = window.location.hash.replace(/^#/, "");
    navigateTo(VIEW_META[initialHash] ? initialHash : "dashboard", { updateHash: false });
    checkHealth(false);
  }

  init();
})();
