// Single source of truth for the CyberSentinel API Gateway URL.
// To switch to a hosted backend later:
//   1. Update API_BASE_URL below (e.g., "https://your-api.example.com").
//   2. Update "host_permissions" in manifest.json to match (e.g., "https://your-api.example.com/*").
globalThis.CYBERSENTINEL_CONFIG = {
  API_BASE_URL: "https://cybersentinel-api-vj49.onrender.com",
  REQUEST_TIMEOUT_MS: 25000 // Backend uses a 20s timeout; allow 25s on the client.
};
