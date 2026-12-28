(function () {
  const form = document.getElementById("scan-form");
  const input = document.getElementById("url-input");
  const button = document.getElementById("scan-btn");
  const output = document.getElementById("output");
  const CS = globalThis.CyberSentinel;

  async function runScan(rawUrl) {
    const check = CS.normalizeAndValidateUrl(rawUrl);
    if (!check.valid) {
      CS.renderError(output, check.error);
      return;
    }

    input.value = check.url;
    button.disabled = true;
    button.textContent = "Scanning...";
    CS.renderLoading(output, check.url);

    try {
      const result = await CS.analyzeUrl(check.url);
      CS.renderResult(output, result, check.url);
    } catch (err) {
      CS.renderError(output, err.message || "Scan failed.");
    } finally {
      button.disabled = false;
      button.textContent = "Scan";
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    runScan(input.value);
  });

  // Automatically scan the right-clicked link passed by background.js.
  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get("url");
  if (targetUrl) {
    runScan(targetUrl);
  }
})();
