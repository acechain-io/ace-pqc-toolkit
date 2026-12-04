// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

(async () => {
  const host = decodeURIComponent(location.hash.slice(1));
  document.getElementById("host").textContent = host;
  const last = (await browser.storage.session.get(`last:${host}`))[`last:${host}`];
  document.getElementById("reason").textContent = last ? `Reason: ${last.reason}.` : "";
})();
