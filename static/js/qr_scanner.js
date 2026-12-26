(() => {
  "use strict";

  const form = document.getElementById("qr-form");
  const fileEl = document.getElementById("qr-file");
  const fullInvEl = document.getElementById("qr-full-inv");
  const bodyEl = document.getElementById("qr-result-body");
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const video = document.getElementById("qr-video");
  const canvas = document.getElementById("qr-canvas");
  const camStart = document.getElementById("cam-start");
  const camCapture = document.getElementById("cam-capture");
  const camStop = document.getElementById("cam-stop");
  let stream = null;

  function el(tag, attrs = {}, text = null) {
    const n = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, String(v)));
    if (text !== null) n.textContent = String(text);
    return n;
  }

  function renderResult(data) {
    if (!bodyEl) return;
    while (bodyEl.firstChild) bodyEl.removeChild(bodyEl.firstChild);
    if (!data.found) {
      bodyEl.appendChild(el("p", { class: "muted" }, (data.risk_notes || ["No QR code detected."]).join(" ")));
      return;
    }
    bodyEl.appendChild(el("span", { class: "badge badge-success" }, `TYPE: ${String(data.content_type || "").toUpperCase()}`));
    bodyEl.appendChild(el("p", { class: "muted", style: "margin-top:8px;" }, "Decoded content (never executed or opened automatically):"));
    bodyEl.appendChild(el("div", { class: "mono-url" }, data.raw_content || ""));
    if (data.parsed_details && Object.keys(data.parsed_details).length > 0) {
      const list = el("ul", { class: "clean-list" });
      Object.entries(data.parsed_details).forEach(([k, v]) => {
        if (v !== null && v !== "") list.appendChild(el("li", {}, `${k.replace(/_/g, " ")}: ${v}`));
      });
      bodyEl.appendChild(list);
    }
    if (Array.isArray(data.risk_notes) && data.risk_notes.length > 0) {
      const ul = el("ul", { class: "clean-list" });
      data.risk_notes.forEach((n) => ul.appendChild(el("li", {}, n)));
      bodyEl.appendChild(ul);
    }
    if (data.investigation && data.investigation.report_url) {
      bodyEl.appendChild(
        el("a", { href: data.investigation.report_url, class: "btn btn-primary btn-sm", style: "margin-top:10px;" }, `Open Report (${data.investigation.risk_level})`)
      );
    }
    bodyEl.appendChild(el("p", { class: "muted", style: "margin-top:10px;" }, data.disclaimer || ""));
  }

  async function submitBlob(blob, filename = "qr.png") {
    const fd = new FormData();
    fd.append("image", blob, filename);
    fd.append("run_full_investigation", String(Boolean(fullInvEl?.checked)));
    if (bodyEl) bodyEl.textContent = "Decoding QR image safely…";
    try {
      const resp = await fetch("/api/qr/analyze", {
        method: "POST",
        headers: { "X-CSRFToken": csrf, Accept: "application/json" },
        body: fd,
      });
      const data = await resp.json();
      if (!resp.ok) {
        if (bodyEl) bodyEl.textContent = data?.error?.message || "QR decoding failed.";
        return;
      }
      renderResult(data);
    } catch {
      if (bodyEl) bodyEl.textContent = "Network error while analyzing QR image.";
    }
  }

  form?.addEventListener("submit", (e) => {
    e.preventDefault();
    const f = fileEl?.files?.[0];
    if (f) submitBlob(f, f.name);
  });

  function stopCamera() {
    if (stream) {
      stream.getTracks().forEach((t) => t.stop());
      stream = null;
    }
    if (video) video.hidden = true;
    if (camCapture) camCapture.hidden = true;
    if (camStop) camStop.hidden = true;
  }

  camStart?.addEventListener("click", async () => {
    if (!navigator.mediaDevices?.getUserMedia) {
      window.ssToast?.("Camera scanning is not supported in this browser.", "warning");
      return;
    }
    try {
      stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      video.srcObject = stream;
      video.hidden = false;
      camCapture.hidden = false;
      camStop.hidden = false;
    } catch {
      window.ssToast?.("Camera permission denied or unavailable.", "warning");
    }
  });

  camCapture?.addEventListener("click", () => {
    if (!video || !canvas) return;
    canvas.width = video.videoWidth || 640;
    canvas.height = video.videoHeight || 480;
    canvas.getContext("2d").drawImage(video, 0, 0);
    canvas.toBlob((blob) => {
      if (blob) submitBlob(blob, "camera-frame.png");
    }, "image/png");
  });

  camStop?.addEventListener("click", stopCamera);
})();
