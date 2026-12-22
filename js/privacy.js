/**
 * Live Privacy & Zero-Network Verification inspector.
 * Audits real runtime browser state: CSP policy, loaded resource origins,
 * cookies, localStorage/sessionStorage, and Web Crypto availability.
 */

/**
 * Collects live verifiable privacy telemetry from the browser environment.
 */
export function runPrivacyAudit() {
  const origin = window.location.origin;

  // 1. Inspect Content-Security-Policy meta tag
  const cspMeta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  const cspContent = cspMeta ? cspMeta.getAttribute('content') || '' : '';
  const blocksOutbound = /connect-src\s+'none'/i.test(cspContent);

  // 2. Inspect Resource Timing API for all network requests made by this page
  let sameOriginResources = [];
  let externalResources = [];
  if (typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function') {
    const entries = performance.getEntriesByType('resource');
    for (const entry of entries) {
      const name = entry.name || '';
      if (name.startsWith('data:') || name.startsWith('blob:')) continue;
      let isSameOrigin = false;
      try {
        const parsed = new URL(name, window.location.href);
        isSameOrigin = parsed.origin === origin;
      } catch {
        isSameOrigin = false;
      }
      const shortPath = (() => {
        try {
          const u = new URL(name, window.location.href);
          return isSameOrigin ? u.pathname : u.origin + u.pathname;
        } catch {
          return name;
        }
      })();

      if (isSameOrigin) {
        sameOriginResources.push({ path: shortPath, type: entry.initiatorType || 'asset' });
      } else {
        externalResources.push({ path: shortPath, type: entry.initiatorType || 'external' });
      }
    }
  }

  // 3. Inspect browser storage & cookies
  const cookieLength = typeof document.cookie === 'string' ? document.cookie.trim().length : 0;
  let localKeys = 0;
  let sessionKeys = 0;
  try {
    localKeys = window.localStorage ? window.localStorage.length : 0;
  } catch {
    localKeys = 0;
  }
  try {
    sessionKeys = window.sessionStorage ? window.sessionStorage.length : 0;
  } catch {
    sessionKeys = 0;
  }

  // 4. Web Crypto & Secure Context
  const hasWebCrypto = Boolean(
    window.crypto &&
      typeof window.crypto.getRandomValues === 'function' &&
      window.crypto.subtle &&
      typeof window.crypto.subtle.encrypt === 'function'
  );
  const isSecureContext = Boolean(window.isSecureContext);

  return {
    cspContent,
    blocksOutbound,
    sameOriginResources,
    externalResources,
    cookieLength,
    localKeys,
    sessionKeys,
    hasWebCrypto,
    isSecureContext,
    checkedAt: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
  };
}

/**
 * Renders live audit metrics into the Privacy Audit drawer DOM.
 * @param {HTMLElement} container
 */
export function renderPrivacyAudit(container) {
  const report = runPrivacyAudit();

  const elExternal = container.querySelector('#audit-external-count');
  const elStorage = container.querySelector('#audit-storage-count');
  const elCspStatus = container.querySelector('#audit-csp-status');
  const elCryptoStatus = container.querySelector('#audit-crypto-status');
  const elCspRaw = container.querySelector('#audit-csp-raw');
  const elResourceLog = container.querySelector('#audit-resource-log');
  const elTimestamp = container.querySelector('#audit-timestamp');

  if (elExternal) {
    const extCount = report.externalResources.length;
    elExternal.textContent = extCount === 0 ? '0 external' : `${extCount} external`;
    elExternal.classList.toggle('is-warn', extCount > 0);
  }

  if (elStorage) {
    const totalStored = report.cookieLength + report.localKeys + report.sessionKeys;
    elStorage.textContent =
      totalStored === 0
        ? '0 cookies · 0 keys'
        : `${report.cookieLength}B cookie · ${report.localKeys + report.sessionKeys} keys`;
    elStorage.classList.toggle('is-warn', totalStored > 0);
  }

  if (elCspStatus) {
    elCspStatus.textContent = report.blocksOutbound ? "connect-src 'none'" : 'Unverified';
    elCspStatus.classList.toggle('is-warn', !report.blocksOutbound);
  }

  if (elCryptoStatus) {
    elCryptoStatus.textContent = report.hasWebCrypto ? 'AES-256-GCM ready' : 'Unavailable';
    elCryptoStatus.classList.toggle('is-warn', !report.hasWebCrypto);
  }

  if (elCspRaw) {
    elCspRaw.textContent = report.cspContent || 'No CSP meta tag detected.';
  }

  if (elResourceLog) {
    elResourceLog.replaceChildren();
    const allEntries = [
      ...report.externalResources.map((r) => ({ ...r, external: true })),
      ...report.sameOriginResources.map((r) => ({ ...r, external: false })),
    ];

    if (allEntries.length === 0) {
      const li = document.createElement('li');
      const left = document.createElement('span');
      left.textContent = 'Only initial document loaded';
      const right = document.createElement('span');
      right.className = 'resource-origin-ok';
      right.textContent = '0 external';
      li.append(left, right);
      elResourceLog.appendChild(li);
    } else {
      for (const item of allEntries) {
        const li = document.createElement('li');
        const pathSpan = document.createElement('span');
        pathSpan.textContent = item.path;
        const badgeSpan = document.createElement('span');
        badgeSpan.className = item.external ? 'resource-origin-ext' : 'resource-origin-ok';
        badgeSpan.textContent = item.external ? 'EXTERNAL' : 'same-origin';
        li.append(pathSpan, badgeSpan);
        elResourceLog.appendChild(li);
      }
    }
  }

  if (elTimestamp) {
    elTimestamp.textContent = `Audited ${report.checkedAt}`;
  }

  return report;
}
