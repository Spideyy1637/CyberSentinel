(function () {
  const form = document.getElementById("scan-form");
  const input = document.getElementById("url-input");
  const button = document.getElementById("scan-btn");
  const output = document.getElementById("output");
  const CS = globalThis.CyberSentinel;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();

    const check = CS.normalizeAndValidateUrl(input.value);
    if (!check.valid) {
      CS.renderError(output, check.error);
      return;
    }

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
  });
})();
