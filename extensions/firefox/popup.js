// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

// Turns the check on or off for the current site. Turning it off forgets
// the pin; the next time it is turned on, a first pin is taken again. The
// background script makes the change, so that it cannot race a check.

(async () => {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  const status = await browser.runtime.sendMessage({ op: "status", url: tab.url });
  const last = status.last;
  document.getElementById("host").textContent = status.host;
  document.getElementById("status").textContent = !status.enabled
    ? "Not checked."
    : status.pinned
      ? `Pinned. Last check: ${last ? `${last.action} (${last.reason})` : "none yet"}.`
      : `On, not pinned yet${last ? `: ${last.reason}` : ""}. Reload the page.`;
  const button = document.getElementById("toggle");
  button.textContent = status.enabled ? "Stop checking and forget the pin" : "Check this site";
  button.onclick = async () => {
    await browser.runtime.sendMessage({ op: "toggle", url: tab.url });
    window.close();
  };
})();
