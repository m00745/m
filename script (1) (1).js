/* ============================================================
   SafeURL — script.js
   Vanilla JS. No frameworks.

   How analysis works
   ------------------
   Each security check lives in its own function (checkHTTPS,
   checkSSL, checkDomainAge, checkBlacklist, checkPhishing). Each
   returns a normalized object so the UI never has to care where
   the data came from:

     { status, title, description, detail, weight }
       status      "pass" | "warn" | "fail"
       title       short headline
       description one-line summary (always visible)
       detail      plain-language guidance (revealed on tap)
       weight      contribution to the trust score

   calculateTrustScore() folds those into a 0–100 number. Today the
   checks return demo data; each one is marked with a TODO showing
   exactly where a real API call would slot in. Swap the body of a
   check for a fetch() and the rest of the app keeps working.
   ============================================================ */

(() => {
  "use strict";

  /* ---- DOM ------------------------------------------------- */
  const els = {
    field: document.getElementById("field"),
    input: document.getElementById("url"),
    button: document.getElementById("analyze"),
    buttonLabel: document.querySelector(".field__button-label"),
    examples: document.getElementById("examples"),
    error: document.getElementById("error"),
    result: document.getElementById("result"),
    resultUrl: document.getElementById("resultUrl"),
    scoreArc: document.getElementById("scoreArc"),
    scoreNumber: document.getElementById("scoreNumber"),
    summary: document.getElementById("summary"),
    checks: document.getElementById("checks"),
    verdict: document.getElementById("verdict"),
    again: document.getElementById("again"),
  };

  const RING_CIRCUMFERENCE = 339.29; // 2 * pi * r (r = 54)
  const ANALYZE_DELAY = 1800; // simulated network time (ms)

  /* Domains we treat as well-known / high trust in the demo. */
  const TRUSTED = ["google.com", "github.com", "apple.com", "microsoft.com"];

  /* Tokens that commonly appear in phishing / scam URLs. */
  const RISKY_KEYWORDS = [
    "login", "verify", "gift", "free", "crypto", "wallet", "bonus",
    "secure-", "account-", "claim", "prize",
  ];

  /* ============================================================
     URL handling
     ============================================================ */

  /** Trim and prepend https:// when the scheme is omitted. */
  function normalizeUrl(raw) {
    let value = (raw || "").trim();
    if (!value) return "";
    if (!/^https?:\/\//i.test(value)) value = "https://" + value;
    return value;
  }

  /** Validate via the native parser; require a dotted host. */
  function parseUrl(raw) {
    try {
      const url = new URL(raw);
      if (!url.hostname.includes(".")) return null;
      return url;
    } catch {
      return null;
    }
  }

  /* ============================================================
     Deterministic pseudo-randomness
     A small string hash seeds stable per-host demo values, so
     re-analyzing the same URL returns the same report.
     ============================================================ */
  function hashString(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0) / 4294967295; // 0..1
  }

  /* ============================================================
     Security checks (demo implementations)
     ============================================================ */

  // --- HTTPS ------------------------------------------------
  function checkHTTPS(url) {
    // TODO (real API): inspect the resolved scheme / redirect chain.
    return url.protocol === "https:"
      ? { status: "pass", title: "HTTPS enabled", description: "Traffic is encrypted in transit.",
          detail: "Data you send to this site — passwords, payment details — is encrypted, so others on the same network can't read it.", weight: 20 }
      : { status: "fail", title: "No HTTPS", description: "Connection is not encrypted.",
          detail: "Anything you type could be intercepted. Avoid entering personal or payment information here.", weight: 20 };
  }

  // --- SSL certificate --------------------------------------
  function checkSSL(url, seed) {
    // TODO (real API): query a certificate inspector (e.g. SSL Labs).
    if (url.protocol !== "https:") {
      return { status: "fail", title: "No SSL certificate", description: "No valid certificate could be verified.",
        detail: "Without a verifiable certificate, there's no way to confirm who actually operates this site.", weight: 18 };
    }
    if (isTrusted(url)) {
      return { status: "pass", title: "Valid SSL certificate", description: "Issued by a trusted authority.",
        detail: "A recognized certificate authority vouches for this site's identity, which makes impersonation much harder.", weight: 18 };
    }
    if (seed > 0.86) {
      return { status: "warn", title: "Certificate expiring soon", description: "Renews in under 14 days.",
        detail: "Usually routine, but an expired certificate would break the secure connection. Worth a second look on sensitive sites.", weight: 18 };
    }
    return { status: "pass", title: "Valid SSL certificate", description: "Certificate chain verified.",
      detail: "The certificate chains back to a trusted root, so the encrypted connection is properly established.", weight: 18 };
  }

  // --- Domain age -------------------------------------------
  function checkDomainAge(url, seed) {
    // TODO (real API): read WHOIS / RDAP creation date.
    if (isTrusted(url)) {
      return { status: "pass", title: "Established domain", description: "Registered for many years.",
        detail: "Long-lived domains are far less likely to be throwaway sites set up for a quick scam.", weight: 16 };
    }
    if (seed < 0.3) {
      return { status: "warn", title: "Recently registered domain", description: "Created within the last 90 days.",
        detail: "Brand-new domains are common in phishing campaigns. Be extra cautious before logging in or paying.", weight: 16 };
    }
    const years = 2 + Math.floor(seed * 9);
    return { status: "pass", title: "Established domain", description: `Registered around ${years} years ago.`,
      detail: "A long registration history is a small but real signal that the site is legitimate and maintained.", weight: 16 };
  }

  // --- Reputation / blacklist -------------------------------
  function checkBlacklist(url, seed) {
    // TODO (real API): check reputation feeds (Safe Browsing, PhishTank, etc.).
    if (isTrusted(url)) {
      return { status: "pass", title: "Clean reputation", description: "Not listed by any service.",
        detail: "No abuse or fraud reports were found for this site across the reputation sources checked.", weight: 24 };
    }
    if (hasRiskyKeyword(url) && seed > 0.55) {
      return { status: "fail", title: "Blacklisted by reputation service", description: "Reported on abuse lists.",
        detail: "One or more services have flagged this site for fraud or abuse. Don't enter any information here.", weight: 24 };
    }
    if (seed > 0.9) {
      return { status: "warn", title: "Limited reputation data", description: "Too little history to assess.",
        detail: "There isn't enough track record to judge reputation. Treat the site as unknown rather than trusted.", weight: 24 };
    }
    return { status: "pass", title: "Clean reputation", description: "No abuse reports found.",
      detail: "Reputation sources currently show no complaints associated with this domain.", weight: 24 };
  }

  // --- Phishing / suspicious keywords -----------------------
  function checkPhishing(url) {
    // TODO (real API): run heuristic / ML phishing detection.
    if (hasRiskyKeyword(url)) {
      return { status: "fail", title: "Suspicious keywords detected", description: "URL contains phishing-style terms.",
        detail: "Scam links often use words like these to look official. Double-check the exact spelling of the domain.", weight: 22 };
    }
    return { status: "pass", title: "No suspicious keywords", description: "URL pattern looks unremarkable.",
      detail: "The address doesn't use the kind of wording typically seen in deceptive or look-alike links.", weight: 22 };
  }

  /* ---- Helpers used by checks ------------------------------ */
  function isTrusted(url) {
    return TRUSTED.some((d) => url.hostname === d || url.hostname.endsWith("." + d));
  }
  function hasRiskyKeyword(url) {
    const haystack = (url.hostname + url.pathname + url.search).toLowerCase();
    return RISKY_KEYWORDS.some((k) => haystack.includes(k));
  }

  /* ============================================================
     Trust score
     ============================================================ */
  function calculateTrustScore(checks) {
    // TODO (real API): prefer an authoritative backend score if returned.
    const total = checks.reduce((s, c) => s + c.weight, 0);
    const earned = checks.reduce((s, c) => {
      const f = c.status === "pass" ? 1 : c.status === "warn" ? 0.5 : 0;
      return s + c.weight * f;
    }, 0);
    return Math.round((earned / total) * 100);
  }

  /** Run every check. The single place to replace with one backend call. */
  function analyzeUrl(url) {
    const seed = hashString(url.hostname);
    const checks = [
      checkHTTPS(url),
      checkSSL(url, seed),
      checkPhishing(url),
      checkDomainAge(url, seed),
      checkBlacklist(url, seed),
    ];
    return { score: calculateTrustScore(checks), checks };
  }

  /* ============================================================
     Score banding -> color, label, recommendation
     ============================================================ */
  function band(score) {
    if (score >= 80) return { color: "var(--safe)", label: "Safe",
      verdict: "This website appears safe to visit." };
    if (score >= 50) return { color: "var(--warn)", label: "Caution",
      verdict: "Proceed with caution. Some security signals require attention." };
    return { color: "var(--danger)", label: "High risk",
      verdict: "This website has multiple high-risk indicators. Avoid visiting unless you trust the source." };
  }

  /* ============================================================
     Icons (inline SVG, colored via currentColor)
     ============================================================ */
  const ICONS = {
    pass: '<svg viewBox="0 0 24 24" fill="none"><path d="M20 6L9 17l-5-5" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    warn: '<svg viewBox="0 0 24 24" fill="none"><path d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    fail: '<svg viewBox="0 0 24 24" fill="none"><path d="M18 6 6 18M6 6l12 12" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    chev: '<svg viewBox="0 0 24 24" fill="none" width="16" height="16"><path d="m6 9 6 6 6-6" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  };

  /* ============================================================
     Rendering
     ============================================================ */
  function renderSummary(checks, tone) {
    const n = (st) => checks.filter((c) => c.status === st).length;
    const pass = n("pass"), warn = n("warn"), fail = n("fail");

    const parts = [`${pass} passed`];
    if (warn) parts.push(`${warn} need${warn === 1 ? "s" : ""} attention`);
    if (fail) parts.push(`${fail} failed`);

    els.summary.innerHTML = `
      <span class="summary__pill"><span class="dot"></span>${tone.label}</span>
      <span class="summary__counts">${parts.join(" · ")}</span>`;
  }

  function renderChecks(checks) {
    els.checks.innerHTML = checks
      .map((c, i) => {
        const id = `check-detail-${i}`;
        return `
        <li class="check" style="animation-delay:${120 + i * 70}ms">
          <button class="check__row" type="button" aria-expanded="false" aria-controls="${id}">
            <span class="check__icon check__icon--${c.status}">${ICONS[c.status]}</span>
            <span class="check__body">
              <span class="check__title">${c.title}</span>
              <span class="check__desc">${c.description}</span>
            </span>
            <span class="check__chev" aria-hidden="true">${ICONS.chev}</span>
          </button>
          <div class="check__detail" id="${id}"><div><p>${c.detail}</p></div></div>
        </li>`;
      })
      .join("");
  }

  function renderResult(displayUrl, report) {
    const { score, checks } = report;
    const tone = band(score);

    // Drive the single accent variable on the card subtree.
    els.result.style.setProperty("--accent", tone.color);

    els.resultUrl.textContent = displayUrl;
    els.verdict.textContent = tone.verdict;
    renderSummary(checks, tone);
    renderChecks(checks);

    // Reveal the card, then animate ring + count-up.
    els.result.hidden = false;
    els.result.classList.remove("is-revealing");
    void els.result.offsetWidth; // restart animation
    els.result.classList.add("is-revealing");

    requestAnimationFrame(() => {
      els.scoreArc.style.strokeDashoffset = String(RING_CIRCUMFERENCE * (1 - score / 100));
      countUp(els.scoreNumber, score, 900);
      els.result.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  }

  /** Animate a number from 0 to target. */
  function countUp(node, target, duration) {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      node.textContent = String(target);
      return;
    }
    const start = performance.now();
    (function frame(now) {
      const p = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - p, 3); // easeOutCubic
      node.textContent = String(Math.round(target * eased));
      if (p < 1) requestAnimationFrame(frame);
    })(start);
  }

  /* ============================================================
     UI state
     ============================================================ */
  function showError(message) {
    els.error.textContent = message;
    els.error.classList.add("is-visible");
  }
  function clearError() { els.error.classList.remove("is-visible"); }

  function setLoading(on) {
    els.button.disabled = on;
    els.input.disabled = on;
    els.field.classList.toggle("is-loading", on);
    els.button.classList.toggle("is-loading", on);
    els.buttonLabel.textContent = on ? "Analyzing..." : "Analyze";
  }

  function resetForm() {
    els.result.hidden = true;
    els.result.classList.remove("is-revealing");
    clearError();
    els.input.value = "";
    els.input.focus();
  }

  /* ============================================================
     Orchestration
     ============================================================ */
  function handleAnalyze() {
    if (els.button.disabled) return; // ignore while loading
    clearError();

    const normalized = normalizeUrl(els.input.value);
    if (!normalized) {
      showError("Enter a website URL to analyze.");
      return;
    }
    els.input.value = normalized; // reflect the cleaned-up value

    const url = parseUrl(normalized);
    if (!url) {
      showError("That doesn't look like a valid URL. Try https://example.com");
      return;
    }

    setLoading(true);

    // Simulated latency. Replace with the real request:
    //   const report = await fetch("/api/analyze", { ... });
    setTimeout(() => {
      renderResult(url.href, analyzeUrl(url));
      setLoading(false);
    }, ANALYZE_DELAY);
  }

  /* ---- Events ---------------------------------------------- */
  els.button.addEventListener("click", handleAnalyze);
  els.again.addEventListener("click", resetForm);

  els.input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); handleAnalyze(); }
  });
  els.input.addEventListener("input", clearError);

  // Example chips fill the field and analyze immediately.
  els.examples.addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    els.input.value = chip.dataset.url;
    handleAnalyze();
  });

  // Expand / collapse an indicator row (event delegation).
  els.checks.addEventListener("click", (e) => {
    const row = e.target.closest(".check__row");
    if (!row) return;
    const open = row.closest(".check").classList.toggle("is-open");
    row.setAttribute("aria-expanded", String(open));
  });
})();
