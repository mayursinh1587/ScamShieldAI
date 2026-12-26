(() => {
  "use strict";

  const form = document.getElementById("inv-form");
  if (!form) return;

  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const endpoint = form.dataset.endpoint;
  const textEl = document.getElementById("inv-text");
  const charCount = document.getElementById("inv-char-count");
  const urlEl = document.getElementById("inv-url");
  const imgEl = document.getElementById("inv-image");
  const zone = document.getElementById("upload-zone");
  const uploadPrompt = document.getElementById("upload-prompt");
  const previewWrap = document.getElementById("img-preview-wrap");
  const previewImg = document.getElementById("img-preview");
  const fileNameEl = document.getElementById("img-file-name");
  const fileSizeEl = document.getElementById("img-file-size");
  const removeImgBtn = document.getElementById("img-remove-btn");
  const deepEl = document.getElementById("inv-deep");
  const langEl = document.getElementById("inv-lang");
  const shareEl = document.getElementById("inv-share-org");
  const privBtn = document.getElementById("privacy-preview-btn");
  const privBox = document.getElementById("privacy-preview-box");
  const privText = document.getElementById("privacy-preview-text");
  const submitBtn = document.getElementById("inv-submit");
  const resetBtn = document.getElementById("inv-reset");
  const loadingEl = document.getElementById("inv-loading");
  const elapsedEl = document.getElementById("inv-elapsed");
  const errorEl = document.getElementById("inv-error");
  const errTitle = document.getElementById("inv-err-title");
  const errMsg = document.getElementById("inv-err-msg");
  const resultEl = document.getElementById("inv-result");
  const stageList = document.getElementById("stage-list");

  const MAX_BYTES = 8 * 1024 * 1024;
  const ALLOWED = new Set(["image/png", "image/jpeg", "image/webp"]);
  let selectedFile = null;
  let timer = null;

  function setMode(next) {
    document.querySelectorAll(".mode-tab").forEach((t) => {
      t.classList.toggle("is-active", t.dataset.mode === next);
    });
    const gm = document.getElementById("group-message");
    const gu = document.getElementById("group-url");
    const gs = document.getElementById("group-screenshot");
    if (gm) gm.hidden = next === "url";
    if (gu) gu.hidden = next === "screenshot";
    if (gs) gs.hidden = next === "url";
  }

  document.querySelectorAll(".mode-tab").forEach((tab) => {
    tab.addEventListener("click", () => setMode(tab.dataset.mode));
  });
  const initTab = document.querySelector(".mode-tab.is-active");
  if (initTab) setMode(initTab.dataset.mode);

  const updateCount = () => {
    if (textEl && charCount) {
      charCount.textContent = `${textEl.value.length.toLocaleString()} / 10,000`;
    }
  };
  textEl?.addEventListener("input", updateCount);
  updateCount();

  function setFile(file) {
    const errNode = document.getElementById("err-image");
    if (errNode) errNode.textContent = "";
    if (!file) return;
    if (!ALLOWED.has(file.type)) {
      if (errNode) errNode.textContent = "Only PNG, JPEG, or WebP images are accepted.";
      return;
    }
    if (file.size > MAX_BYTES) {
      if (errNode) errNode.textContent = "Image exceeds the 8 MB limit.";
      return;
    }
    selectedFile = file;
    if (previewImg) previewImg.src = URL.createObjectURL(file);
    if (fileNameEl) fileNameEl.textContent = file.name;
    if (fileSizeEl) fileSizeEl.textContent = `${(file.size / 1024).toFixed(1)} KB`;
    if (uploadPrompt) uploadPrompt.hidden = true;
    if (previewWrap) previewWrap.hidden = false;
  }

  function clearFile() {
    selectedFile = null;
    if (imgEl) imgEl.value = "";
    if (previewImg) previewImg.removeAttribute("src");
    if (uploadPrompt) uploadPrompt.hidden = false;
    if (previewWrap) previewWrap.hidden = true;
  }

  privBtn?.addEventListener("click", async () => {
    const resp = await fetch("/api/privacy/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
      body: JSON.stringify({ text: textEl?.value || "", url: urlEl?.value || "", has_image: Boolean(selectedFile) }),
    });
    const d = await resp.json();
    if (privText && privBox) {
      const summary = d.total_redactions > 0
        ? `${d.total_redactions} sensitive item(s) will be redacted (${Object.keys(d.counts || {}).join(", ")}). Preview: ${d.redacted_text}`
        : "No obvious sensitive items detected. Remember to blur personal details in uploaded screenshots.";
      privText.textContent = summary;
      privBox.hidden = false;
    }
  });

  if (zone && imgEl) {
    zone.addEventListener("click", (e) => {
      if (e.target.closest("#img-remove-btn")) return;
      imgEl.click();
    });
    zone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        imgEl.click();
      }
    });
    zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("is-dragover"); });
    zone.addEventListener("dragleave", () => zone.classList.remove("is-dragover"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      zone.classList.remove("is-dragover");
      const f = e.dataTransfer?.files?.[0];
      if (f) setFile(f);
    });
    imgEl.addEventListener("change", () => {
      const f = imgEl.files?.[0];
      if (f) setFile(f);
    });
  }
  removeImgBtn?.addEventListener("click", (e) => { e.stopPropagation(); clearFile(); });

  resetBtn?.addEventListener("click", () => {
    form.reset();
    clearFile();
    updateCount();
    ["err-text", "err-url", "err-image"].forEach((id) => {
      const n = document.getElementById(id);
      if (n) n.textContent = "";
    });
    if (errorEl) errorEl.hidden = true;
    if (resultEl) resultEl.hidden = true;
    window.ssToast?.("Form cleared.");
  });

  function showErr(title, message) {
    if (errTitle) errTitle.textContent = title;
    if (errMsg) errMsg.textContent = message;
    if (errorEl) errorEl.hidden = false;
    window.ssToast?.(message, "error");
  }

  function el(tag, attrs = {}, text = null) {
    const node = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
    if (text !== null) node.textContent = String(text);
    return node;
  }

  function renderResult(data) {
    if (!resultEl) return;
    while (resultEl.firstChild) resultEl.removeChild(resultEl.firstChild);

    const card = el("div", { class: "panel" });
    const head = el("div", { class: "panel-header" });
    const left = el("div");
    left.appendChild(el("span", { class: "eyebrow" }, `${data.category || "Investigation"} · ${String(data.status || "").toUpperCase()}`));
    const score = data.risk?.score;
    left.appendChild(el("h3", {}, `Risk Level: ${data.risk?.level || "UNKNOWN"}${score !== null && score !== undefined ? ` (${score}/100)` : ""}`));
    head.appendChild(left);

    const actions = el("div", { class: "actions-cell" });
    if (data.report_url) actions.appendChild(el("a", { href: data.report_url, class: "btn btn-primary btn-sm" }, "Open Full Report"));
    if (data.pdf_url) actions.appendChild(el("a", { href: data.pdf_url, class: "btn btn-secondary btn-sm" }, "Download PDF"));
    head.appendChild(actions);
    card.appendChild(head);

    card.appendChild(el("p", {}, data.summary || "Investigation completed."));
    if (typeof score === "number") {
      const track = el("div", { class: "dist-track", style: "height:10px;margin:10px 0;" });
      const cls = score >= 50 ? "level-high" : score >= 25 ? "level-medium" : "level-low";
      track.appendChild(el("div", { class: `dist-fill ${cls}`, style: `width:${Math.min(100, Math.max(0, score))}%` }));
      card.appendChild(track);
    }
    card.appendChild(el("p", { class: "muted" }, "This score is an investigative assessment based on available signals and is not a calibrated probability of fraud."));
    const evCount = Array.isArray(data.evidence) ? data.evidence.length : 0;
    const warnCount = Array.isArray(data.warning_signs) ? data.warning_signs.length : 0;
    card.appendChild(el("p", { class: "muted" }, `Warning signs: ${warnCount} · Evidence citations: ${evCount} · Providers: ${(data.metadata?.providers_used || []).join(", ") || "none"}`));

    // Update pipeline stages sidebar with ACTUAL backend-reported stages only
    const stages = data.metadata?.stages;
    if (stageList && Array.isArray(stages) && stages.length > 0) {
      while (stageList.firstChild) stageList.removeChild(stageList.firstChild);
      stages.forEach((s, idx) => {
        const li = el("li");
        li.appendChild(el("span", {}, String(idx + 1)));
        li.appendChild(document.createTextNode(`${String(s.stage).replace(/_/g, " ")} — ${s.status}`));
        stageList.appendChild(li);
      });
    }

    resultEl.appendChild(card);
    resultEl.hidden = false;
    window.ssToast?.("Investigation completed.");
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    ["err-text", "err-url", "err-image"].forEach((id) => {
      const n = document.getElementById(id);
      if (n) n.textContent = "";
    });
    if (errorEl) errorEl.hidden = true;
    if (resultEl) resultEl.hidden = true;

    const text = (textEl?.value || "").trim();
    const url = (urlEl?.value || "").trim();
    const img = selectedFile;
    if (!text && !url && !img) {
      showErr("Input Required", "Provide a suspicious message, URL, or screenshot before analyzing.");
      return;
    }
    if (url && !/^https?:\/\//i.test(url)) {
      const eu = document.getElementById("err-url");
      if (eu) eu.textContent = "URL must begin with http:// or https://.";
      return;
    }

    submitBtn.disabled = true;
    if (loadingEl) loadingEl.hidden = false;
    const start = Date.now();
    if (elapsedEl) elapsedEl.textContent = "0s";
    timer = window.setInterval(() => {
      if (elapsedEl) elapsedEl.textContent = `${Math.floor((Date.now() - start) / 1000)}s`;
    }, 1000);

    try {
      let opts;
      if (img) {
        const fd = new FormData();
        if (text) fd.append("text", text);
        if (url) fd.append("url", url);
        fd.append("deep_research", String(Boolean(deepEl?.checked)));
        fd.append("output_language", langEl?.value || "auto");
        fd.append("share_with_org", String(Boolean(shareEl?.checked)));
        fd.append("image", img);
        opts = {
          method: "POST",
          headers: { "X-CSRFToken": csrfToken, Accept: "application/json" },
          body: fd,
        };
      } else {
        opts = {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken, Accept: "application/json" },
          body: JSON.stringify({
            text,
            url: url || null,
            output_language: langEl?.value || "auto",
            deep_research: Boolean(deepEl?.checked),
            share_with_org: Boolean(shareEl?.checked),
          }),
        };
      }

      const resp = await fetch(endpoint, opts);
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showErr(`Request Failed (HTTP ${resp.status})`, data?.error?.message || "Unexpected error.");
        return;
      }
      renderResult(data);
    } catch {
      showErr("Network Error", "Could not complete the investigation request. Please try again.");
    } finally {
      window.clearInterval(timer);
      if (loadingEl) loadingEl.hidden = true;
      submitBtn.disabled = false;
    }
  });
})();
