(() => {
  "use strict";

  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const upgradeBtn = document.getElementById("razorpay-upgrade-btn");
  const reconcileBtns = [
    document.getElementById("reconcile-orders-btn"),
    document.getElementById("reconcile-orders-btn-alt"),
  ].filter(Boolean);
  const statusBanner = document.getElementById("rzp-status-banner");

  // --- Integrated Billing Tabs ---
  const tabBtns = document.querySelectorAll("[data-billing-tab]");
  const panels = document.querySelectorAll("[data-billing-panel]");
  function switchTab(target) {
    const key = ["overview", "checkout", "history"].includes(target) ? target : "overview";
    tabBtns.forEach((btn) => {
      const active = btn.dataset.billingTab === key;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    panels.forEach((p) => {
      p.hidden = p.dataset.billingPanel !== key;
    });
    if (window.location.hash !== `#${key}`) {
      window.history.replaceState(null, "", `#${key}`);
    }
  }
  if (tabBtns.length && panels.length) {
    const initial = (window.location.hash || "").replace("#", "");
    if (["overview", "checkout", "history"].includes(initial)) switchTab(initial);
    tabBtns.forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.billingTab)));
    document.querySelectorAll("[data-billing-open]").forEach((el) => {
      el.addEventListener("click", () => {
        switchTab(el.dataset.billingOpen);
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });
  }

  // --- Payment Method Pills ---
  document.querySelectorAll('input[name="rzp_method"]').forEach((radio) => {
    radio.addEventListener("change", () => {
      document.querySelectorAll(".rzp-method-pill").forEach((pill) => {
        pill.classList.toggle("is-selected", pill.querySelector("input")?.checked === true);
      });
    });
  });

  // --- Step Progress Tracker ---
  function setStep(activeKey, state = "active") {
    const order = ["order", "gateway", "verify", "done"];
    const idx = order.indexOf(activeKey);
    document.querySelectorAll("#rzp-steps .rzp-step").forEach((li) => {
      const liIdx = order.indexOf(li.dataset.step);
      li.classList.remove("is-ready", "is-active", "is-done", "is-error");
      if (liIdx < idx) {
        li.classList.add("is-done");
      } else if (liIdx === idx) {
        li.classList.add(state === "error" ? "is-error" : state === "done" ? "is-done" : "is-active");
      }
    });
  }
  function showStatus(msg, variant = "info") {
    if (!statusBanner) return;
    statusBanner.hidden = false;
    statusBanner.className = `rzp-status-banner is-${variant}`;
    statusBanner.textContent = msg;
  }

  // --- Load Website Logo as Data URI for Reliable Razorpay Rendering ---
  let cachedLogoDataUrl = null;
  async function loadLogoDataUrl(url) {
    if (cachedLogoDataUrl) return cachedLogoDataUrl;
    if (!url) return `${window.location.origin}/static/images/favicon.png`;
    try {
      const resp = await fetch(url);
      const blob = await resp.blob();
      const dataUrl = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onloadend = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(blob);
      });
      cachedLogoDataUrl = dataUrl;
      return dataUrl;
    } catch {
      return `${window.location.origin}/static/images/favicon.png`;
    }
  }

  // --- Reconcile Pending Orders ---
  reconcileBtns.forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const resp = await fetch("/api/payments/reconcile", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
        });
        const data = await resp.json();
        if (!resp.ok) {
          window.ssToast?.(data?.error?.message || "Could not reconcile orders.", "error");
          return;
        }
        if (data.recovered_count > 0) {
          window.ssToast?.(`Recovered ${data.recovered_count} captured test payment(s). Pro activated!`);
          window.setTimeout(() => window.location.reload(), 900);
        } else {
          window.ssToast?.("No pending captured test payments found.", "warning");
        }
      } catch {
        window.ssToast?.("Network error checking pending orders.", "error");
      } finally {
        btn.disabled = false;
      }
    });
  });

  if (!upgradeBtn) return;

  upgradeBtn.addEventListener("click", async () => {
    upgradeBtn.disabled = true;
    setStep("order", "active");
    showStatus("Creating secure Razorpay test order…", "info");

    try {
      const [orderResp, logoImage] = await Promise.all([
        fetch("/api/payments/create-order", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
        }),
        loadLogoDataUrl(upgradeBtn.dataset.logoUrl),
      ]);
      const order = await orderResp.json();
      if (!orderResp.ok) {
        setStep("order", "error");
        showStatus(order?.error?.message || "Could not create test order.", "error");
        window.ssToast?.(order?.error?.message || "Could not create test order.", "error");
        upgradeBtn.disabled = false;
        return;
      }

      if (typeof window.Razorpay !== "function") {
        setStep("gateway", "error");
        showStatus("Razorpay Checkout script failed to load. Check your network connection.", "error");
        window.ssToast?.("Razorpay Checkout script failed to load.", "error");
        upgradeBtn.disabled = false;
        return;
      }

      const selectedMethod =
        document.querySelector('input[name="rzp_method"]:checked')?.value ||
        order.preferred_method ||
        "netbanking";
      const isLight = document.documentElement.getAttribute("data-theme") === "light";

      setStep("gateway", "active");
      showStatus("Complete your payment in the Razorpay window below…", "info");

      const rzp = new window.Razorpay({
        key: order.key_id,
        amount: order.amount,
        currency: order.currency,
        name: "ScamShield AI",
        description: "Pro Plan — ₹199/mo (Test Mode)",
        image: logoImage,
        order_id: order.order_id,
        prefill: {
          name: order.user_name,
          email: order.user_email,
          method: selectedMethod,
        },
        config: selectedMethod === "netbanking" ? (order.checkout_config || undefined) : undefined,
        retry: { enabled: true },
        theme: {
          color: isLight ? "#0284c7" : "#22d3ee",
          backdrop_color: isLight ? "rgba(12, 26, 46, 0.36)" : "rgba(9, 9, 11, 0.72)",
        },
        handler: async (resp) => {
          setStep("verify", "active");
          showStatus("Verifying payment signature on server…", "info");
          try {
            const verifyResp = await fetch("/api/payments/verify", {
              method: "POST",
              headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
              body: JSON.stringify(resp),
            });
            const vdata = await verifyResp.json();
            if (verifyResp.ok) {
              setStep("done", "done");
              showStatus("Payment verified! Activating Pro membership…", "success");
              window.location.href = vdata.success_url || vdata.receipt_url || "/billing";
            } else {
              setStep("verify", "error");
              showStatus(vdata?.error?.message || "Payment verification failed.", "error");
              window.ssToast?.(vdata?.error?.message || "Payment verification failed.", "error");
              window.setTimeout(() => window.location.reload(), 1200);
            }
          } catch {
            setStep("verify", "error");
            showStatus("Network error verifying payment. Use 'Check Pending Orders' to reconcile.", "error");
            upgradeBtn.disabled = false;
          }
        },
        modal: {
          ondismiss: async () => {
            await fetch("/api/payments/failure", {
              method: "POST",
              headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
              body: JSON.stringify({ razorpay_order_id: order.order_id, reason: "Checkout dismissed by user" }),
            });
            setStep("order", "active");
            showStatus("Checkout cancelled. You can retry whenever you're ready.", "warning");
            window.ssToast?.("Test checkout cancelled.", "warning");
            upgradeBtn.disabled = false;
          },
        },
      });
      rzp.on("payment.failed", async (resp) => {
        await fetch("/api/payments/failure", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
          body: JSON.stringify({
            razorpay_order_id: order.order_id,
            reason: resp?.error?.description || "Test payment failed",
          }),
        });
        setStep("gateway", "error");
        showStatus(`Test payment failed: ${resp?.error?.description || "Unknown error"}`, "error");
        window.ssToast?.(`Test payment failed: ${resp?.error?.description || "Unknown error"}`, "error");
        upgradeBtn.disabled = false;
      });
      rzp.open();
    } catch {
      setStep("order", "error");
      showStatus("Network error creating Razorpay test order.", "error");
      window.ssToast?.("Network error creating Razorpay test order.", "error");
      upgradeBtn.disabled = false;
    }
  });
})();
