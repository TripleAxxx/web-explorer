'use strict';

/**
 * SinkScanner
 *
 * Scans observable surfaces in a browser session for canary markers.
 * On a hit, classifies the sink type, infers a vulnerability signal,
 * and records it via pool.recordHit().
 *
 * Surfaces:
 *   HTTP responses  → html_reflection, header_reflection, url_reflection
 *   HTTP requests   → api_propagation
 *   DOM (post-JS)   → dom_injection
 *   Storage         → storage_persistence
 *   Errors          → error_leak
 *
 * Typical Playwright wiring:
 *
 *   const scanner = new SinkScanner(pool);
 *
 *   page.on('response', async res => {
 *     const body = await res.text().catch(() => '');
 *     scanner.scanResponse(res.url(), body, res.headers());
 *   });
 *
 *   page.on('request', req => {
 *     scanner.scanRequest(req.url(), req.method(), req.postData() ?? '', req.headers());
 *   });
 *
 *   // After each state transition:
 *   const domText = await page.evaluate(() => document.body.innerHTML);
 *   scanner.scanDom(domText, page.url());
 *
 *   const storage = await page.evaluate(() => ({ ...localStorage }));
 *   scanner.scanStorage(storage, page.url());
 *
 *   page.on('console', msg => {
 *     if (msg.type() === 'error') scanner.scanError(msg.text(), page.url());
 *   });
 */

class SinkScanner {
  /**
   * @param {import('./canary-pool').CanaryPool} pool
   */
  constructor(pool) {
    this._pool = pool;

    /**
     * Dedup set. Key: `${canaryId}:${sinkType}:${url}`
     * @type {Set<string>}
     */
    this._seen = new Set();
  }

  /**
   * Scan an HTTP response (body + headers).
   *
   * @param {string} url
   * @param {string} body
   * @param {Record<string, string>} headers
   * @returns {ScanResult[]}
   */
  scanResponse(url, body, headers) {
    const results = [];

    if (body) {
      const contentType = headers['content-type'] ?? '';
      results.push(...this._scanBody(body, url, contentType));
    }

    for (const [name, value] of Object.entries(headers)) {
      if (!value) continue;
      results.push(...this._scanHeader(name, value, url));
    }

    return results;
  }

  /**
   * Scan an outgoing request. A hit means injected data is being
   * forwarded in a subsequent request (api_propagation).
   *
   * @param {string} url
   * @param {string} method
   * @param {string} body
   * @param {Record<string, string>} headers
   * @returns {ScanResult[]}
   */
  scanRequest(url, method, body, headers) {
    const results = [];

    const urlHits = this._pool.scan(url);
    for (const { id, context } of urlHits) {
      results.push(...this._record(id, {
        type:        'api_propagation',
        location:    `${method} request URL`,
        url,
        context,
        vuln_signal: inferRequestUrlSignal(url),
      }));
    }

    if (body && ['POST', 'PUT', 'PATCH'].includes(method.toUpperCase())) {
      const bodyHits = this._pool.scan(body);
      for (const { id, context } of bodyHits) {
        results.push(...this._record(id, {
          type:        'api_propagation',
          location:    `${method} request body`,
          url,
          context,
          vuln_signal: 'Data Forwarding',
        }));
      }
    }

    for (const [name, value] of Object.entries(headers)) {
      if (STANDARD_REQUEST_HEADERS.has(name.toLowerCase())) continue;
      const headerHits = this._pool.scan(value);
      for (const { id, context } of headerHits) {
        results.push(...this._record(id, {
          type:        'api_propagation',
          location:    `request header: ${name}`,
          url,
          context,
          vuln_signal: 'Header Propagation',
        }));
      }
    }

    return results;
  }

  /**
   * Scan DOM content after JavaScript has run.
   * Prefer innerHTML over innerText for richer context.
   *
   * @param {string} domContent
   * @param {string} pageUrl
   * @returns {ScanResult[]}
   */
  scanDom(domContent, pageUrl) {
    if (!domContent) return [];

    const hits    = this._pool.scan(domContent);
    const results = [];

    for (const { id, context } of hits) {
      const { signal, note } = inferHtmlContext(context, id);
      results.push(...this._record(id, {
        type:        'dom_injection',
        location:    `DOM — ${note}`,
        url:         pageUrl,
        context,
        vuln_signal: signal,
      }));
    }

    return results;
  }

  /**
   * Scan localStorage / sessionStorage / cookie values.
   * A hit indicates stored data that may surface later (Stored XSS risk).
   *
   * @param {Record<string, string>} storageMap
   * @param {string} pageUrl
   * @param {'localStorage'|'sessionStorage'|'cookie'} [storageType='localStorage']
   * @returns {ScanResult[]}
   */
  scanStorage(storageMap, pageUrl, storageType = 'localStorage') {
    const results = [];

    for (const [key, value] of Object.entries(storageMap)) {
      const hits = this._pool.scan(value);
      for (const { id, context } of hits) {
        results.push(...this._record(id, {
          type:        'storage_persistence',
          location:    `${storageType} → ${key}`,
          url:         pageUrl,
          context,
          vuln_signal: 'Stored XSS',
        }));
      }
    }

    return results;
  }

  /**
   * Scan error messages, console output, and stack traces.
   *
   * @param {string} errorText
   * @param {string} pageUrl
   * @returns {ScanResult[]}
   */
  scanError(errorText, pageUrl) {
    if (!errorText) return [];

    const hits    = this._pool.scan(errorText);
    const results = [];

    for (const { id, context } of hits) {
      results.push(...this._record(id, {
        type:        'error_leak',
        location:    'error/console output',
        url:         pageUrl,
        context,
        vuln_signal: inferErrorSignal(context),
      }));
    }

    return results;
  }

  /** Clear the dedup set (call between sessions or after pool.clear()). */
  clearSeen() {
    this._seen.clear();
  }

  /**
   * Content-type-aware body scan.
   *
   * @param {string} body
   * @param {string} url
   * @param {string} contentType
   * @returns {ScanResult[]}
   */
  _scanBody(body, url, contentType) {
    const hits    = this._pool.scan(body);
    const results = [];
    const isHtml  = contentType.includes('text/html');
    const isJson  = contentType.includes('application/json') || contentType.includes('text/json');

    for (const { id, context } of hits) {
      let sinkType   = 'html_reflection';
      let vulnSignal = 'XSS';
      let location   = 'response body';

      if (isHtml) {
        const inferred = inferHtmlContext(context, id);
        vulnSignal = inferred.signal;
        location   = `HTML response — ${inferred.note}`;
      } else if (isJson) {
        sinkType   = 'html_reflection';
        vulnSignal = 'JSON Reflection';
        location   = 'JSON response body';
      } else {
        vulnSignal = 'Reflection';
        location   = 'response body (text)';
      }

      results.push(...this._record(id, {
        type:        sinkType,
        location,
        url,
        context,
        vuln_signal: vulnSignal,
      }));
    }

    return results;
  }

  /**
   * @param {string} name
   * @param {string} value
   * @param {string} responseUrl
   * @returns {ScanResult[]}
   */
  _scanHeader(name, value, responseUrl) {
    const hits    = this._pool.scan(value);
    const results = [];
    const lname   = name.toLowerCase();

    for (const { id, context } of hits) {
      const { type, signal } = inferHeaderSignal(lname);

      results.push(...this._record(id, {
        type,
        location:    `response header: ${name}`,
        url:         responseUrl,
        context,
        vuln_signal: signal,
      }));
    }

    return results;
  }

  /**
   * Dedup, then record via the pool.
   *
   * @param {string} canaryId
   * @param {import('./canary-pool').SinkRecord} sink
   * @returns {ScanResult[]}
   */
  _record(canaryId, sink) {
    const dedupKey = `${canaryId}:${sink.type}:${sink.url}`;
    if (this._seen.has(dedupKey)) return [];

    this._seen.add(dedupKey);
    this._pool.recordHit(canaryId, sink);

    return [{ canaryId, sink }];
  }
}

/**
 * Classify the context window around a canary in HTML/DOM content.
 * Operates on the short context string from pool.scan() — no HTML parser required.
 *
 * @param {string} context
 * @param {string} canaryId
 * @returns {{ signal: string, note: string }}
 */
function inferHtmlContext(context, canaryId) {
  const pos    = context.indexOf(canaryId);
  const before = pos > -1 ? context.slice(0, pos) : context;

  // Event handler: onclick="CANARY  onload='CANARY
  if (/on\w+=["']?\s*$/.test(before)) {
    return { signal: 'XSS', note: 'event handler attribute' };
  }

  if (/javascript:/i.test(before)) {
    return { signal: 'XSS', note: 'javascript: URL' };
  }

  // URL-bearing attributes
  if (/(?:href|src|action|formaction|data|ping|srcset)=["']?\s*$/.test(before)) {
    return { signal: 'XSS', note: 'URL attribute' };
  }

  // Generic attribute value
  if (/=["']?\s*$/.test(before)) {
    return { signal: 'XSS', note: 'HTML attribute value' };
  }

  // Inside an open <script> block
  if (/<script(?:\s[^>]*)?>(?![\s\S]*<\/script>)/i.test(before)) {
    return { signal: 'XSS', note: 'script block' };
  }

  // JS string / template literal (common in SSR)
  if (/[`"']\s*$/.test(before)) {
    return { signal: 'XSS', note: 'JS string context' };
  }

  return { signal: 'XSS', note: 'HTML body reflection' };
}

/**
 * @param {string} lname Lowercase header name
 * @returns {{ type: string, signal: string }}
 */
function inferHeaderSignal(lname) {
  if (lname === 'location') {
    return { type: 'url_reflection', signal: 'Open Redirect' };
  }
  if (lname === 'set-cookie') {
    return { type: 'header_reflection', signal: 'Cookie Injection' };
  }
  if (lname === 'content-security-policy') {
    return { type: 'header_reflection', signal: 'CSP Injection' };
  }
  if (lname === 'access-control-allow-origin') {
    return { type: 'header_reflection', signal: 'CORS Misconfiguration' };
  }
  if (lname.startsWith('x-')) {
    return { type: 'header_reflection', signal: 'Custom Header Reflection' };
  }
  return { type: 'header_reflection', signal: 'Header Reflection' };
}

/**
 * @param {string} url
 * @returns {string}
 */
function inferRequestUrlSignal(url) {
  try {
    const u = new URL(url);
    if (u.pathname.includes('WEXP')) return 'IDOR / Path Injection';
    return 'SSRF / IDOR';
  } catch {
    return 'SSRF / IDOR';
  }
}

/**
 * @param {string} context
 * @returns {string}
 */
function inferErrorSignal(context) {
  const c = context.toLowerCase();

  if (c.includes('sql') || c.includes('query') || c.includes('syntax error')) {
    return 'SQL Injection';
  }
  if (c.includes('path') || c.includes('file') || c.includes('directory')) {
    return 'Path Disclosure';
  }
  if (c.includes('template') || c.includes('render') || c.includes('jinja') || c.includes('twig')) {
    return 'SSTI';
  }
  if (c.includes('ldap') || c.includes('active directory')) {
    return 'LDAP Injection';
  }
  if (c.includes('xml') || c.includes('xpath')) {
    return 'XML / XPath Injection';
  }
  if (c.includes('stack') || c.includes('traceback') || c.includes('exception')) {
    return 'Stack Trace Disclosure';
  }

  return 'Error Disclosure';
}

/**
 * Browser-set request headers that are not expected to carry injected values.
 */
const STANDARD_REQUEST_HEADERS = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'cache-control',
  'connection',
  'content-length',
  'content-type',
  'cookie',
  'dnt',
  'host',
  'origin',
  'pragma',
  'referer',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
  'te',
  'upgrade-insecure-requests',
  'user-agent',
]);

module.exports = { SinkScanner };

/**
 * @typedef {object} ScanResult
 * @property {string}                             canaryId
 * @property {import('./canary-pool').SinkRecord} sink
 */
