(() => {
  "use strict";

  const SIDEBAR_KEY = "scamshield_sidebar_collapsed_v3";
  const THEME_KEY = "scamshield_theme_pref_v2"; // dark | light | system

  // Global toast helper
  window.ssToast = (message, variant = "success") => {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const node = document.createElement("div");
    node.className = `toast toast-${variant}`;
    node.setAttribute("role", variant === "error" ? "alert" : "status");
    node.textContent = String(message);
    container.appendChild(node);
    window.setTimeout(() => node.remove(), 4500);
  };

  // Theme management: Dark, Light, System
  const mql = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
  function resolveTheme(pref) {
    if (pref === "light") return "light";
    if (pref === "dark") return "dark";
    return mql && mql.matches ? "light" : "dark";
  }
  function applyTheme(pref) {
    const resolved = resolveTheme(pref);
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.dataset.themePref = pref;
    const btn = document.getElementById("theme-toggle-btn");
    if (btn) {
      btn.title = `Theme: ${pref.charAt(0).toUpperCase() + pref.slice(1)} (click to cycle)`;
      btn.setAttribute("aria-label", `Theme: ${pref}. Click to switch.`);
    }
  }
  let themePref = "dark";
  try {
    themePref = window.localStorage.getItem(THEME_KEY) || "dark";
  } catch { /* ignore */ }
  applyTheme(themePref);
  mql?.addEventListener?.("change", () => {
    if (themePref === "system") applyTheme("system");
  });
  document.getElementById("theme-toggle-btn")?.addEventListener("click", () => {
    const order = ["dark", "light", "system"];
    themePref = order[(order.indexOf(themePref) + 1) % order.length];
    try { window.localStorage.setItem(THEME_KEY, themePref); } catch { /* ignore */ }
    applyTheme(themePref);
    window.ssToast?.(`Theme set to ${themePref.charAt(0).toUpperCase() + themePref.slice(1)}`);
  });

  // Public nav toggle
  const pubBtn = document.getElementById("pub-menu-btn");
  const pubLinks = document.getElementById("pub-links");
  if (pubBtn && pubLinks) {
    pubBtn.addEventListener("click", () => {
      const open = pubLinks.classList.toggle("is-open");
      pubBtn.setAttribute("aria-expanded", String(open));
    });
  }

  // Remembered collapsible sidebar + mobile scroll lock
  const shell = document.getElementById("app-shell");
  const collapseBtn = document.getElementById("sidebar-collapse-btn");
  function applyCollapsed(collapsed) {
    if (!shell) return;
    shell.classList.toggle("is-collapsed", collapsed);
    if (collapseBtn) {
      collapseBtn.setAttribute("aria-expanded", String(!collapsed));
      collapseBtn.setAttribute("aria-label", collapsed ? "Expand sidebar" : "Collapse sidebar");
      collapseBtn.title = collapsed ? "Expand sidebar" : "Collapse sidebar";
    }
  }
  try {
    if (window.localStorage.getItem(SIDEBAR_KEY) === "1") applyCollapsed(true);
  } catch { /* ignore */ }

  collapseBtn?.addEventListener("click", () => {
    const next = !shell?.classList.contains("is-collapsed");
    applyCollapsed(next);
    try { window.localStorage.setItem(SIDEBAR_KEY, next ? "1" : "0"); } catch { /* ignore */ }
  });

  function setMobileDrawer(open) {
    shell?.classList.toggle("is-mobile-open", open);
    document.body.classList.toggle("nav-locked", open);
  }
  document.getElementById("mobile-menu-btn")?.addEventListener("click", () => {
    setMobileDrawer(!shell?.classList.contains("is-mobile-open"));
  });
  document.getElementById("sidebar-backdrop")?.addEventListener("click", () => setMobileDrawer(false));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") setMobileDrawer(false);
  });

  // Profile dropdown
  const trigger = document.getElementById("profile-trigger");
  const menu = document.getElementById("profile-menu");
  if (trigger && menu) {
    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = menu.hidden;
      menu.hidden = !willOpen;
      trigger.setAttribute("aria-expanded", String(willOpen));
    });
    document.addEventListener("click", (e) => {
      if (!menu.hidden && !e.target.closest("#profile-dropdown-wrap")) {
        menu.hidden = true;
        trigger.setAttribute("aria-expanded", "false");
      }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !menu.hidden) {
        menu.hidden = true;
        trigger.setAttribute("aria-expanded", "false");
      }
    });
  }

  // Accessible custom confirmation dialog
  const modal = document.getElementById("confirm-modal");
  const modalMsg = document.getElementById("confirm-modal-message");
  const modalOk = document.getElementById("confirm-modal-ok");
  const modalCancel = document.getElementById("confirm-modal-cancel");
  let pendingForm = null;
  if (modal && modalMsg && modalOk && modalCancel) {
    document.querySelectorAll("form[data-confirm]").forEach((form) => {
      form.addEventListener("submit", (e) => {
        if (form.dataset.confirmed === "1") return;
        e.preventDefault();
        pendingForm = form;
        modalMsg.textContent = form.dataset.confirm || "Proceed with this action?";
        modal.hidden = false;
        modalOk.focus();
      });
    });
    const closeModal = () => {
      modal.hidden = true;
      pendingForm = null;
    };
    modalCancel.addEventListener("click", closeModal);
    modal.addEventListener("click", (e) => { if (e.target === modal) closeModal(); });
    modalOk.addEventListener("click", () => {
      if (pendingForm) {
        pendingForm.dataset.confirmed = "1";
        pendingForm.submit();
      }
      closeModal();
    });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !modal.hidden) closeModal(); });
  }

  // Show/hide password toggles
  document.querySelectorAll("[data-toggle-pw]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.togglePw);
      if (!target) return;
      const show = target.type === "password";
      target.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });
  });

  // Password strength meter
  const pwInput = document.querySelector("[data-strength-input]");
  const fill = document.getElementById("pw-meter-fill");
  const label = document.getElementById("pw-meter-label");
  if (pwInput && fill && label) {
    pwInput.addEventListener("input", () => {
      const val = pwInput.value || "";
      let score = 0;
      if (val.length >= 8) score++;
      if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score++;
      if (/\d/.test(val)) score++;
      if (/[^A-Za-z0-9]/.test(val)) score++;
      const colors = ["#ef4444", "#ef4444", "#f59e0b", "#10b981", "#10b981"];
      const labels = ["Very weak", "Weak", "Fair", "Good", "Strong"];
      fill.style.width = `${score * 25}%`;
      fill.style.background = colors[score];
      label.textContent = val ? `Strength: ${labels[score]}` : "Use 8+ chars with mixed case, numbers, or symbols.";
    });
  }
})();


// History Kanban / List View Toggle + Instant Quick Search + Filter Panel
(() => {
  const VIEW_KEY = "scamshield_history_view_v1";
  const toggleBtns = document.querySelectorAll("[data-view-target]");
  const panels = document.querySelectorAll("[data-view-panel]");
  if (toggleBtns.length && panels.length) {
    function setView(mode) {
      const target = mode === "list" ? "list" : "kanban";
      toggleBtns.forEach((btn) => {
        const active = btn.dataset.viewTarget === target;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-pressed", String(active));
      });
      panels.forEach((p) => {
        p.hidden = p.dataset.viewPanel !== target;
      });
      try { window.localStorage.setItem(VIEW_KEY, target); } catch { /* ignore */ }
    }
    let saved = "kanban";
    try { saved = window.localStorage.getItem(VIEW_KEY) || "kanban"; } catch { /* ignore */ }
    setView(saved);
    toggleBtns.forEach((btn) => {
      btn.addEventListener("click", () => setView(btn.dataset.viewTarget));
    });
  }

  // Toggle Pro advanced filter panel
  const filterBtn = document.getElementById("toggle-filter-drawer");
  const filterPanel = document.getElementById("advanced-filter-panel");
  if (filterBtn && filterPanel) {
    filterBtn.addEventListener("click", () => {
      const willShow = filterPanel.hidden;
      filterPanel.hidden = !willShow;
      filterBtn.setAttribute("aria-expanded", String(willShow));
    });
  }

  // Client-side instant search across both Kanban cards and List rows
  const quickSearch = document.getElementById("board-quick-search");
  if (quickSearch) {
    const applyFilter = () => {
      const q = (quickSearch.value || "").trim().toLowerCase();
      document.querySelectorAll("[data-filter-text]").forEach((el) => {
        const hay = el.dataset.filterText || "";
        el.hidden = Boolean(q && !hay.includes(q));
      });
      // Update column count badges dynamically
      document.querySelectorAll("[data-kanban-col]").forEach((col) => {
        const visible = col.querySelectorAll(".agro-task-card:not([hidden])").length;
        const badge = col.querySelector("[data-col-count]");
        if (badge) badge.textContent = String(visible);
      });
    };
    quickSearch.addEventListener("input", applyFilter);
  }
})();


// Blurred Sidebar: explicit Light/Dark theme switch buttons + Jump-to-page filter
(() => {
  const THEME_KEY = "scamshield_theme_pref_v2";
  document.querySelectorAll("[data-set-theme]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pref = btn.dataset.setTheme === "light" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", pref);
      document.documentElement.dataset.themePref = pref;
      try { window.localStorage.setItem(THEME_KEY, pref); } catch { /* ignore */ }
      window.ssToast?.(`Theme set to ${pref === "light" ? "Light" : "Dark"}`);
    });
  });

  const navSearch = document.getElementById("sidebar-nav-filter");
  if (navSearch) {
    navSearch.addEventListener("input", () => {
      const q = (navSearch.value || "").trim().toLowerCase();
      document.querySelectorAll(".blur-nav-item").forEach((item) => {
        const label = (item.textContent || "").toLowerCase();
        item.hidden = Boolean(q && !label.includes(q));
      });
    });
  }
})();


// Interactive Motion Graphics: Glass Cursor Spotlight + Scroll Reveal
(() => {
  const prefersReduced = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
  if (prefersReduced) return;

  // Pointer-tracked specular highlight on glass cards
  document.addEventListener(
    "pointermove",
    (e) => {
      const card = e.target.closest?.(".panel, .agro-task-card");
      if (!card) return;
      const rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
      card.style.setProperty("--my", `${e.clientY - rect.top}px`);
    },
    { passive: true }
  );

  // Subtle scroll-triggered entrance for below-the-fold sections
  if ("IntersectionObserver" in window) {
    const targets = document.querySelectorAll(".section-block, .two-col > .panel, .pricing-card");
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-revealed");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.08, rootMargin: "0px 0px -30px 0px" }
    );
    targets.forEach((el) => {
      const rect = el.getBoundingClientRect();
      if (rect.top > window.innerHeight * 0.92) {
        el.classList.add("will-reveal");
        observer.observe(el);
      }
    });
  }
})();


// Pro Motion Graphics Engine: Scroll Progress Beam, KPI Count-Up & Subtle 3D Tilt
(() => {
  const prefersReduced = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
  if (prefersReduced) return;

  // 1. Top Scroll Progress Beam
  const bar = document.createElement("div");
  bar.className = "ss-scroll-progress";
  bar.setAttribute("aria-hidden", "true");
  document.body.appendChild(bar);
  const updateProgress = () => {
    const doc = document.documentElement;
    const max = doc.scrollHeight - doc.clientHeight;
    const pct = max > 0 ? Math.min(Math.max(window.scrollY / max, 0), 1) : 0;
    bar.style.transform = `scaleX(${pct})`;
  };
  updateProgress();
  window.addEventListener("scroll", updateProgress, { passive: true });
  window.addEventListener("resize", updateProgress, { passive: true });

  // 2. Smooth Ease-Out Cubic KPI Count-Up
  document.querySelectorAll(".metric-value").forEach((el) => {
    const raw = (el.textContent || "").trim();
    if (!/^\d+$/.test(raw)) return;
    const target = parseInt(raw, 10);
    if (!Number.isFinite(target) || target <= 0) return;
    const duration = 760;
    const start = performance.now();
    const tick = (now) => {
      const t = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - t, 3);
      el.textContent = String(Math.round(target * eased));
      if (t < 1) requestAnimationFrame(tick);
    };
    el.textContent = "0";
    requestAnimationFrame(tick);
  });

  // 3. Subtle 3D Glass Tilt on Feature, Pricing & Metric Cards (desktop pointer only)
  const canHover = window.matchMedia?.("(hover: hover) and (pointer: fine)")?.matches;
  if (canHover) {
    document.querySelectorAll(".features-grid .panel, .pricing-card, .metric-panel").forEach((card) => {
      card.classList.add("is-tilt-card");
      card.addEventListener("pointermove", (e) => {
        const rect = card.getBoundingClientRect();
        const px = (e.clientX - rect.left) / rect.width - 0.5;
        const py = (e.clientY - rect.top) / rect.height - 0.5;
        card.style.transform = `perspective(900px) rotateX(${(-py * 5.5).toFixed(2)}deg) rotateY(${(px * 5.5).toFixed(2)}deg) translateY(-3px)`;
      });
      card.addEventListener("pointerleave", () => {
        card.style.transform = "";
      });
    });
  }
})();


// Ultra-Smooth Inertia Layer: Lerped Scroll Bar & Smooth Page Crossfade
(() => {
  const prefersReduced = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
  if (prefersReduced) return;

  // 1. Lerped momentum scroll progress beam
  const bar = document.querySelector(".ss-scroll-progress");
  if (bar) {
    let current = 0;
    let target = 0;
    let rafId = null;
    const render = () => {
      current += (target - current) * 0.16;
      if (Math.abs(target - current) < 0.0005) current = target;
      bar.style.transform = `scaleX(${current.toFixed(4)})`;
      if (Math.abs(target - current) >= 0.0005) {
        rafId = requestAnimationFrame(render);
      } else {
        rafId = null;
      }
    };
    const updateTarget = () => {
      const doc = document.documentElement;
      const max = doc.scrollHeight - doc.clientHeight;
      target = max > 0 ? Math.min(Math.max(window.scrollY / max, 0), 1) : 0;
      if (!rafId) rafId = requestAnimationFrame(render);
    };
    window.addEventListener("scroll", updateTarget, { passive: true });
    window.addEventListener("resize", updateTarget, { passive: true });
  }

  // 2. Smooth fade-out transition on internal page navigation (zero jarring flash)
  document.addEventListener("click", (e) => {
    const link = e.target.closest?.("a[href]");
    if (!link) return;
    if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    if (link.target && link.target !== "_self") return;
    if (link.hasAttribute("download")) return;
    const href = link.getAttribute("href") || "";
    if (!href || href.startsWith("#") || href.startsWith("javascript:") || href.startsWith("mailto:")) return;
    try {
      const dest = new URL(link.href, window.location.href);
      if (dest.origin !== window.location.origin) return;
      if (dest.pathname === window.location.pathname && dest.search === window.location.search && dest.hash) return;
      if (dest.pathname.includes("/pdf") || dest.pathname.includes("/download")) return;
      e.preventDefault();
      document.body.classList.add("is-page-leaving");
      window.setTimeout(() => {
        window.location.href = dest.href;
      }, 150);
    } catch {
      /* ignore invalid URLs */
    }
  });
  // Restore visibility if user hits browser Back/Forward cache
  window.addEventListener("pageshow", () => {
    document.body.classList.remove("is-page-leaving");
  });
})();


// Glassmorphic Drag & Drop File Upload Cards (live thumbnail preview + clear)
(() => {
  document.querySelectorAll("[data-file-drop]").forEach((zone) => {
    const inputId = zone.dataset.fileDrop;
    const input = document.getElementById(inputId);
    const prompt = zone.querySelector("[data-drop-prompt]");
    const preview = zone.querySelector("[data-drop-preview]");
    const img = zone.querySelector("[data-preview-img]");
    const nameEl = zone.querySelector("[data-preview-name]");
    const sizeEl = zone.querySelector("[data-preview-size]");
    const clearBtn = zone.querySelector("[data-preview-clear]");
    if (!input || !prompt || !preview) return;

    let objUrl = null;
    const showFile = (file) => {
      if (!file) {
        if (objUrl) URL.revokeObjectURL(objUrl);
        objUrl = null;
        prompt.hidden = false;
        preview.hidden = true;
        return;
      }
      if (objUrl) URL.revokeObjectURL(objUrl);
      objUrl = URL.createObjectURL(file);
      if (img) img.src = objUrl;
      if (nameEl) nameEl.textContent = file.name;
      if (sizeEl) sizeEl.textContent = `${(file.size / 1024).toFixed(1)} KB · Ready to inspect`;
      prompt.hidden = true;
      preview.hidden = false;
    };

    input.addEventListener("change", () => showFile(input.files?.[0] || null));

    ["dragenter", "dragover"].forEach((evt) => {
      zone.addEventListener(evt, (e) => {
        e.preventDefault();
        zone.classList.add("is-dragover");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      zone.addEventListener(evt, (e) => {
        e.preventDefault();
        zone.classList.remove("is-dragover");
      });
    });
    zone.addEventListener("drop", (e) => {
      const files = e.dataTransfer?.files;
      if (files && files.length) {
        const dt = new DataTransfer();
        dt.items.add(files[0]);
        input.files = dt.files;
        showFile(files[0]);
      }
    });

    clearBtn?.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      input.value = "";
      showFile(null);
    });
  });
})();


// Custom Glassmorphic Dropdown Menu Portal (upgrades every <select> site-wide)
(() => {
  let openMenu = null;
  let openTrigger = null;

  const closeOpen = () => {
    if (openMenu) {
      openMenu.remove();
      openMenu = null;
    }
    if (openTrigger) {
      openTrigger.setAttribute("aria-expanded", "false");
      openTrigger = null;
    }
  };

  document.addEventListener("click", (e) => {
    if (openMenu && !e.target.closest?.(".ss-select-menu") && !e.target.closest?.(".ss-select-wrap")) {
      closeOpen();
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && openMenu) {
      const t = openTrigger;
      closeOpen();
      t?.focus();
    }
  });
  window.addEventListener("resize", closeOpen, { passive: true });
  window.addEventListener("scroll", closeOpen, { passive: true, capture: true });

  const chevronSvg =
    '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>';
  const checkSvg =
    '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>';

  document.querySelectorAll("select:not([multiple]):not([data-native-select])").forEach((sel) => {
    if (sel.dataset.ssEnhanced === "1") return;
    sel.dataset.ssEnhanced = "1";

    const wrap = document.createElement("div");
    wrap.className = "ss-select-wrap";
    sel.parentNode.insertBefore(wrap, sel);
    wrap.appendChild(sel);
    sel.classList.add("ss-select-native");

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "ss-select-trigger";
    trigger.disabled = sel.disabled;
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");

    const labelSpan = document.createElement("span");
    labelSpan.className = "ss-select-label";
    const chevSpan = document.createElement("span");
    chevSpan.className = "ss-select-chevron";
    chevSpan.innerHTML = chevronSvg;
    trigger.append(labelSpan, chevSpan);
    wrap.appendChild(trigger);

    const syncLabel = () => {
      const opt = sel.options[sel.selectedIndex] || sel.options[0];
      labelSpan.textContent = opt ? opt.textContent : "Select…";
      trigger.disabled = sel.disabled;
    };
    syncLabel();
    sel.addEventListener("change", syncLabel);

    const buildMenu = () => {
      if (openTrigger === trigger) {
        closeOpen();
        return;
      }
      closeOpen();
      if (sel.disabled) return;

      const menu = document.createElement("div");
      menu.className = "ss-select-menu";
      menu.setAttribute("role", "listbox");

      Array.from(sel.options).forEach((opt, idx) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `ss-select-option${idx === sel.selectedIndex ? " is-selected" : ""}`;
        btn.setAttribute("role", "option");
        btn.setAttribute("aria-selected", String(idx === sel.selectedIndex));
        btn.disabled = opt.disabled;

        const txt = document.createElement("span");
        txt.textContent = opt.textContent;
        const chk = document.createElement("span");
        chk.className = "ss-select-check";
        chk.innerHTML = checkSvg;
        btn.append(txt, chk);

        btn.addEventListener("click", (e) => {
          e.stopPropagation();
          sel.selectedIndex = idx;
          sel.dispatchEvent(new Event("change", { bubbles: true }));
          syncLabel();
          closeOpen();
          trigger.focus();
        });
        menu.appendChild(btn);
      });

      document.body.appendChild(menu);

      // Position cleanly via fixed coordinates (auto flip-up if near bottom)
      const rect = trigger.getBoundingClientRect();
      const menuRect = menu.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom - 12;
      const openUp = spaceBelow < menuRect.height && rect.top > menuRect.height + 12;
      const top = openUp ? Math.max(8, rect.top - menuRect.height - 6) : Math.min(window.innerHeight - menuRect.height - 8, rect.bottom + 6);
      const width = Math.max(rect.width, 176);
      const left = Math.min(Math.max(8, rect.left), window.innerWidth - width - 8);
      menu.style.top = `${top}px`;
      menu.style.left = `${left}px`;
      menu.style.width = `${width}px`;

      trigger.setAttribute("aria-expanded", "true");
      openMenu = menu;
      openTrigger = trigger;
    };

    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      buildMenu();
    });
    trigger.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        if (!openMenu) buildMenu();
      }
    });
  });
})();
