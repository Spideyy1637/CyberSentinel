// Shared helpers used by both popup.js and results.js (no build step required).
(function () {
  const { API_BASE_URL, REQUEST_TIMEOUT_MS } = globalThis.CYBERSENTINEL_CONFIG;

  function normalizeAndValidateUrl(rawInput) {
    const trimmed = (rawInput || "").trim();
    if (!trimmed) {
      return { valid: false, error: "Please enter or paste a URL to scan." };
    }

    const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;

    let parsed;
    try {
      parsed = new URL(withScheme);
    } catch {
      return { valid: false, error: "Invalid URL format (example: https://example.com)." };
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { valid: false, error: "Only http:// and https:// URLs can be scanned." };
    }

    if (!parsed.hostname.includes(".") && parsed.hostname !== "localhost" && !parsed.hostname.startsWith("[")) {
      return { valid: false, error: "Please enter a valid domain name (example: https://example.com)." };
    }

    return { valid: true, url: parsed.href };
  }

  async function analyzeUrl(url) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    const endpoint = `${API_BASE_URL.replace(/\/+$/, "")}/api/analyze`;

    try {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
        signal: controller.signal
      });

      let payload = null;
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }

      if (!response.ok) {
        const message =
          (payload && (payload.error || payload.details)) ||
          `Server returned HTTP ${response.status}.`;
        throw new Error(message);
      }

      if (!payload || typeof payload.risk_level !== "string") {
        throw new Error("Received an unexpected response from the CyberSentinel API.");
      }

      return payload;
    } catch (err) {
      if (err.name === "AbortError") {
        throw new Error("Scan timed out after 25 seconds. The backend may be busy or unavailable.");
      }
      if (err instanceof TypeError) {
        throw new Error(
          `Cannot reach CyberSentinel API at ${API_BASE_URL}. Make sure the Node.js gateway and ML service are running.`
        );
      }
      throw err;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function getRiskClass(riskLevel) {
    const key = (riskLevel || "").toLowerCase();
    if (key === "safe") return "risk-safe";
    if (key === "suspicious") return "risk-suspicious";
    if (key === "dangerous") return "risk-dangerous";
    if (key === "inconclusive") return "risk-inconclusive";
    return "risk-unknown";
  }

  function formatRiskScore(score) {
    if (typeof score !== "number" || Number.isNaN(score)) return "N/A";
    return `${(score * 100).toFixed(1)}%`;
  }

  function buildSslCard(ssl) {
    if (!ssl || typeof ssl !== "object") return null;

    let statusClass = "ssl-ok";
    let title = "Valid SSL Certificate";
    let detail = ssl.issuer ? `Issued by ${ssl.issuer}` : "Certificate verified";

    if (ssl.error) {
      statusClass = "ssl-muted";
      title = "SSL Unavailable / Error";
      detail = ssl.error;
    } else if (ssl.expired) {
      statusClass = "ssl-bad";
      title = "SSL Certificate Expired";
      detail = ssl.not_after ? `Expired on ${ssl.not_after}` : "Certificate is expired";
    } else if (ssl.domain_match === false) {
      statusClass = "ssl-warn";
      title = "SSL Domain Mismatch";
      detail = ssl.subject ? `Issued to ${ssl.subject}` : "Hostname does not match certificate";
    } else if (typeof ssl.days_remaining === "number" && ssl.days_remaining < 30) {
      statusClass = "ssl-warn";
      title = "SSL Expiring Soon";
      detail = `${ssl.days_remaining} day${ssl.days_remaining === 1 ? "" : "s"} remaining`;
    } else if (typeof ssl.days_remaining === "number") {
      detail = `${detail} (${ssl.days_remaining} days left)`;
    }

    const card = el("div", `ssl-card ${statusClass}`);
    card.appendChild(el("div", "ssl-title", title));
    card.appendChild(el("div", "ssl-detail", detail));
    return card;
  }

  function renderLoading(container, url) {
    container.textContent = "";
    const box = el("div", "status-box");
    box.setAttribute("role", "status");
    const row = el("div", "loading-box");
    row.appendChild(el("div", "spinner"));
    const copy = el("div", "loading-copy");
    copy.appendChild(el("div", "loading-title", "Scanning URL..."));
    copy.appendChild(el("div", "loading-sub", "Checking lexical structure, SSL, and WHOIS metadata."));
    if (url) {
      copy.appendChild(el("div", "url-preview", url));
    }
    row.appendChild(copy);
    box.appendChild(row);
    const track = el("div", "cs-scan-track");
    track.appendChild(el("div", "cs-scan-indicator"));
    box.appendChild(track);
    container.appendChild(box);
  }

  function renderError(container, message) {
    container.textContent = "";
    const box = el("div", "status-box error-box");
    box.appendChild(el("div", "error-title", "Scan Failed"));
    box.appendChild(el("div", "error-message", message));
    box.appendChild(
      el("div", "error-note", "Unable to determine whether this URL is safe. Do not assume it is safe.")
    );
    container.appendChild(box);
  }

  function createStatusIcon(riskClass) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");

    const add = (tag, attrs) => {
      const node = document.createElementNS(ns, tag);
      Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
      svg.appendChild(node);
    };

    if (riskClass === "risk-safe") {
      add("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" });
      add("path", { d: "m9 12 2 2 4-4" });
    } else if (riskClass === "risk-suspicious") {
      add("path", { d: "m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z" });
      add("line", { x1: "12", y1: "9", x2: "12", y2: "13" });
      add("line", { x1: "12", y1: "17", x2: "12.01", y2: "17" });
    } else if (riskClass === "risk-dangerous") {
      add("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" });
      add("line", { x1: "12", y1: "8", x2: "12", y2: "12" });
      add("line", { x1: "12", y1: "16", x2: "12.01", y2: "16" });
    } else {
      // Inconclusive / unknown
      add("circle", { cx: "12", cy: "12", r: "10" });
      add("path", { d: "M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3" });
      add("line", { x1: "12", y1: "17", x2: "12.01", y2: "17" });
    }
    return svg;
  }

  function animateScore(node, score) {
    if (typeof score !== "number" || Number.isNaN(score)) {
      node.textContent = "N/A";
      return;
    }
    const target = Math.max(0, Math.min(100, score * 100));
    const reduced =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      node.textContent = `${target.toFixed(1)}%`;
      return;
    }
    const duration = 380;
    const start = performance.now();
    function tick(now) {
      const p = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      node.textContent = `${(target * eased).toFixed(1)}%`;
      if (p < 1) requestAnimationFrame(tick);
    }
    node.textContent = "0.0%";
    requestAnimationFrame(tick);
  }

  function renderResult(container, data, fallbackUrl) {
    container.textContent = "";
    const riskClass = getRiskClass(data.risk_level);
    const isPopup = typeof document !== "undefined" && document.body.classList.contains("popup-body");
    const scorePct = typeof data.risk_score === "number"
      ? Math.max(2, Math.min(100, data.risk_score * 100))
      : 0;

    const card = el("div", `result-card ${riskClass}`);

    // Header: verdict badge + animated risk score + confidence hierarchy
    const header = el("div", "result-header");
    const verdictGroup = el("div", "verdict-group");
    verdictGroup.appendChild(el("span", "verdict-label", "Assessment"));
    const badge = el("span", `risk-badge ${riskClass}`);
    badge.appendChild(createStatusIcon(riskClass));
    badge.appendChild(document.createTextNode(data.risk_level || "Unknown"));
    verdictGroup.appendChild(badge);
    header.appendChild(verdictGroup);

    const metrics = el("div", "metrics");
    const scoreEl = el("div", `score-value ${riskClass}`, formatRiskScore(data.risk_score));
    metrics.appendChild(scoreEl);
    animateScore(scoreEl, data.risk_score);
    metrics.appendChild(
      el("div", "metric-item", `Confidence: ${data.confidence ? String(data.confidence).toUpperCase() : "N/A"}`)
    );
    if (data.model_confidence && data.model_confidence !== data.confidence) {
      metrics.appendChild(
        el("div", "metric-item metric-sub", `Model: ${String(data.model_confidence).toUpperCase()}`)
      );
    }
    header.appendChild(metrics);
    card.appendChild(header);

    // Risk progress bar (animates smoothly from 0 -> target width)
    const barTrack = el("div", "risk-bar-track");
    const barFill = el("div", `risk-bar-fill ${riskClass}`);
    barFill.style.width = "0%";
    barTrack.appendChild(barFill);
    card.appendChild(barTrack);
    requestAnimationFrame(() => {
      barFill.style.width = `${scorePct}%`;
    });

    // Assessment note (shortener / SSL unverified / HTTP caveat)
    if (data.assessment_note) {
      const noteClass = riskClass === "risk-suspicious"
        ? "assessment-note note-warn"
        : "assessment-note";
      card.appendChild(el("div", noteClass, String(data.assessment_note)));
    }

    // Scanned URL (never auto-navigated)
    const urlSection = el("div", "section");
    urlSection.appendChild(el("div", "section-label", "Scanned URL"));
    urlSection.appendChild(el("div", "scanned-url", data.url || fallbackUrl || ""));
    card.appendChild(urlSection);

    // SSL Info (collapsible in popup when healthy, always open on results page or SSL issue)
    const sslCard = buildSslCard(data.ssl_info);
    if (sslCard) {
      const sslHasIssue = Boolean(
        data.ssl_info && (data.ssl_info.error || data.ssl_info.expired || data.ssl_info.domain_match === false)
      );
      const sslDetails = el("details", "section-details");
      if (!isPopup || sslHasIssue) sslDetails.setAttribute("open", "");
      sslDetails.appendChild(el("summary", "", "SSL Certificate"));
      const sslBody = el("div", "details-body");
      sslBody.appendChild(sslCard);
      sslDetails.appendChild(sslBody);
      card.appendChild(sslDetails);
    }

    // Feature Flags (collapsible in popup when empty, open when flags exist or on results page)
    const flags = Array.isArray(data.feature_flags) ? data.feature_flags : [];
    const flagsDetails = el("details", "section-details");
    if (!isPopup || flags.length > 0) flagsDetails.setAttribute("open", "");
    flagsDetails.appendChild(
      el("summary", "", `Detected Characteristics (${flags.length})`)
    );
    const flagsBody = el("div", "details-body");
    if (flags.length > 0) {
      const list = el("ul", "flags-list");
      flags.forEach((flag) => {
        list.appendChild(el("li", "flag-item", String(flag)));
      });
      flagsBody.appendChild(list);
    } else {
      flagsBody.appendChild(el("div", "empty-flags", "No suspicious URL characteristics flagged."));
    }
    flagsDetails.appendChild(flagsBody);
    card.appendChild(flagsDetails);

    // Disclaimer
    card.appendChild(
      el(
        "p",
        "disclaimer",
        "Disclaimer: Automated model predictions are not a guarantee that a URL is safe. Always verify suspicious links before entering sensitive information."
      )
    );

    container.appendChild(card);
  }

  globalThis.CyberSentinel = {
    normalizeAndValidateUrl,
    analyzeUrl,
    renderLoading,
    renderError,
    renderResult
  };
})();
