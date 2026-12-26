(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const root = document.getElementById("report-intel-root");
  if (!root) return;
  const publicId = root.dataset.publicId;

  function el(tag, attrs = {}, text = null) {
    const n = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, String(v)));
    if (text !== null) n.textContent = String(text);
    return n;
  }

  // 1. Cytoscape.js Interactive Evidence Connection Map
  const cyEl = document.getElementById("cy-graph");
  const detailEl = document.getElementById("cy-node-detail");
  if (cyEl) {
    fetch(`/reports/${encodeURIComponent(publicId)}/graph`, { headers: { Accept: "application/json" } })
      .then((r) => (r.ok ? r.json() : null))
      .then((graph) => {
        if (!graph || !Array.isArray(graph.nodes) || graph.nodes.length === 0 || typeof window.cytoscape !== "function") {
          if (detailEl) detailEl.textContent = "No graph nodes available or graph library blocked offline.";
          return;
        }
        const isLight = document.documentElement.getAttribute("data-theme") === "light";
        const colorFor = (sev) => {
          if (sev === "high" || sev === "critical") return "#ef4444";
          if (sev === "medium") return "#f59e0b";
          if (sev === "low") return "#10b981";
          return "#64748b";
        };
        const cy = window.cytoscape({
          container: cyEl,
          elements: [...graph.nodes, ...graph.edges],
          style: [
            {
              selector: "node",
              style: {
                label: "data(label)",
                "font-size": 10,
                color: isLight ? "#1c1917" : "#f4f4f5",
                "text-valign": "bottom",
                "text-margin-y": 5,
                "background-color": (ele) => colorFor(ele.data("severity")),
                width: 28,
                height: 28,
                "border-width": 2,
                "border-color": isLight ? "#ffffff" : "#18181b",
              },
            },
            {
              selector: "edge",
              style: {
                label: "data(label)",
                "font-size": 8,
                color: isLight ? "#57534e" : "#a1a1aa",
                "line-color": isLight ? "#cbd5e1" : "#3f3f46",
                "target-arrow-color": isLight ? "#cbd5e1" : "#3f3f46",
                "target-arrow-shape": "triangle",
                "curve-style": "bezier",
                width: 1.5,
              },
            },
          ],
          layout: { name: "cose", animate: false },
        });
        cy.on("tap", "node", (evt) => {
          const d = evt.target.data();
          while (detailEl.firstChild) detailEl.removeChild(detailEl.firstChild);
          detailEl.appendChild(el("strong", {}, `${d.type.toUpperCase()}: ${d.full_label || d.label}`));
          if (d.detail) detailEl.appendChild(el("p", { style: "margin:4px 0 0;" }, d.detail));
          if (d.url && /^https?:\/\//i.test(d.url)) {
            detailEl.appendChild(el("a", { href: d.url, target: "_blank", rel: "noopener noreferrer" }, "Open verified source"));
          }
        });
        document.getElementById("cy-layout-select")?.addEventListener("change", (e) => {
          cy.layout({ name: e.target.value, animate: false }).run();
        });
        document.getElementById("cy-fit-btn")?.addEventListener("click", () => cy.fit());
        document.getElementById("cy-fs-btn")?.addEventListener("click", () => {
          cyEl.classList.toggle("is-fullscreen");
          cy.resize();
          cy.fit();
        });
      })
      .catch(() => {});
  }

  // 2. Contextual AI Investigation Copilot Chat
  const msgBox = document.getElementById("copilot-messages");
  const copForm = document.getElementById("copilot-form");
  const copInput = document.getElementById("copilot-input");
  const copBtn = document.getElementById("copilot-send");
  if (!msgBox || !copForm) return;

  function appendBubble(m) {
    const bubble = el("div", { class: `chat-bubble ${m.role === "user" ? "chat-user" : "chat-assistant"}` }, m.content);
    if (Array.isArray(m.citations) && m.citations.length > 0) {
      const cit = el("div", { class: "muted", style: "margin-top:6px;font-size:0.75rem;" });
      cit.appendChild(document.createTextNode("Sources: "));
      m.citations.forEach((c) => {
        if (c.url && /^https?:\/\//i.test(c.url)) {
          cit.appendChild(el("a", { href: c.url, target: "_blank", rel: "noopener noreferrer", style: "margin-right:8px;" }, `[${c.id}] ${c.domain || c.title}`));
        }
      });
      bubble.appendChild(cit);
    }
    msgBox.appendChild(bubble);
    msgBox.scrollTop = msgBox.scrollHeight;
  }

  fetch(`/api/reports/${encodeURIComponent(publicId)}/copilot`, { headers: { Accept: "application/json" } })
    .then((r) => (r.ok ? r.json() : { messages: [] }))
    .then((d) => {
      (d.messages || []).forEach(appendBubble);
    });

  document.querySelectorAll("[data-copilot-prompt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (copInput) copInput.value = btn.dataset.copilotPrompt;
      copForm.requestSubmit();
    });
  });

  copForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = (copInput?.value || "").trim();
    if (!q) return;
    appendBubble({ role: "user", content: q });
    copInput.value = "";
    copBtn.disabled = true;
    try {
      const resp = await fetch(`/api/reports/${encodeURIComponent(publicId)}/copilot`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
        body: JSON.stringify({ question: q }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        appendBubble({ role: "assistant", content: `Error: ${data?.error?.message || "Copilot request failed."}` });
        return;
      }
      if (data.message) appendBubble(data.message);
    } catch {
      appendBubble({ role: "assistant", content: "Network error contacting AI Copilot." });
    } finally {
      copBtn.disabled = false;
    }
  });
})();
