const MENU_ID = "scan-with-cybersentinel";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID,
      title: "Scan with CyberSentinel",
      contexts: ["link"]
    });
  });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== MENU_ID || !info.linkUrl) {
    return;
  }

  // Pass the URL via query parameter so the MV3 service worker stays stateless
  // and never loses data if Chrome suspends it.
  const resultsUrl = chrome.runtime.getURL(
    `results.html?url=${encodeURIComponent(info.linkUrl)}`
  );

  chrome.tabs.create({ url: resultsUrl });
});
