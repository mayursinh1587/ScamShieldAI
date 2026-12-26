(() => {
  "use strict";

  const form = document.getElementById("safety-form");
  const body = document.getElementById("safety-plan-body");
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  if (!form || !body) return;

  function el(tag, attrs = {}, text = null) {
    const n = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, String(v)));
    if (text !== null) n.textContent = String(text);
    return n;
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const checked = Array.from(form.querySelectorAll('input[name="situations"]:checked')).map((c) => c.value);
    const resp = await fetch("/api/safety/respond", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
      body: JSON.stringify({ situations: checked }),
    });
    const data = await resp.json();
    while (body.firstChild) body.removeChild(body.firstChild);

    body.appendChild(el("span", { class: `badge ${data.overall_urgency === "CRITICAL" ? "badge-danger" : "badge-warning"}` }, `URGENCY: ${data.overall_urgency}`));
    (data.sections || []).forEach((s) => {
      const card = el("div", { class: "subcard", style: "margin-top:10px;" });
      card.appendChild(el("strong", {}, s.title));
      const ul = el("ul", { class: "clean-list" });
      (s.steps || []).forEach((st) => ul.appendChild(el("li", {}, st)));
      card.appendChild(ul);
      body.appendChild(card);
    });
    body.appendChild(el("p", { class: "muted", style: "margin-top:10px;" }, data.safety_note || ""));
  });
})();
