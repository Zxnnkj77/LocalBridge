// Intentionally empty: LocalBridge calls chrome.tabs / chrome.tabGroups from here through Playwright with fixed
// scripts. The extension has no host permissions and no content scripts, so it can't read or change any page.
self.localbridgeReady = true;
// Calling an extension API now and then keeps this service worker from being shut down while the browser is open.
setInterval(() => chrome.runtime.getPlatformInfo(() => {}), 20000);
