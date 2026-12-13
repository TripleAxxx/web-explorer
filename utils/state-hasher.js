'use strict';

const crypto = require('crypto');

/**
 * StateHasher
 *
 * Produces a stable fingerprint for a browser state.
 *
 * A state is the 4-tuple:
 *   (url, dom_skeleton, auth_signals, active_endpoints)
 *
 * Design goals:
 *   - Same logical state → same hash across visits
 *   - Different logical states → different hashes
 *   - Dynamic content (timestamps, CSRF tokens, random IDs) stripped
 *   - Auth-context changes produce a different hash
 *
 * DOM skeleton and auth signals are extracted inside the browser via
 * page.evaluate(); this module only hashes the results and has no
 * Playwright dependency.
 */

class StateHasher {
  /**
   * Final state hash from the four components.
   * @param {StateTuple} tuple
   * @returns {string} 16-char hex hash
   */
  hash(tuple) {
    const normalized = this._normalize(tuple);
    return crypto
      .createHash('sha256')
      .update(JSON.stringify(normalized))
      .digest('hex')
      .slice(0, 16);
  }

  /**
   * Browser-side script that builds the DOM skeleton.
   * Pass the returned string to page.evaluate().
   *
   * Captures structure (tags, stable classes, roles, form fields, link/button presence).
   * Strips text, IDs, data-* attributes, inline styles, and token-like class names.
   *
   * @returns {string}
   */
  static get browserScript() {
    return function extractDomSkeleton() {
      const IGNORED_TAGS = new Set([
        'script', 'style', 'noscript', 'meta', 'link', 'head', 'title',
      ]);

      const TOKEN_PATTERN = /^[a-f0-9]{8,}$|^\d+$|^[A-Za-z0-9+/]{20,}={0,2}$/;

      function isStableClass(cls) {
        if (TOKEN_PATTERN.test(cls)) return false;
        // Drop dynamic utility classes such as w-[200px]
        if (cls.includes('[') || cls.includes(']')) return false;
        return true;
      }

      function walkNode(node, depth) {
        if (depth > 12) return null;
        if (node.nodeType !== Node.ELEMENT_NODE) return null;

        const tag = node.tagName.toLowerCase();
        if (IGNORED_TAGS.has(tag)) return null;

        const style = window.getComputedStyle(node);
        if (style.display === 'none' || style.visibility === 'hidden') return null;

        const entry = { tag };

        const classes = [...node.classList]
          .filter(isStableClass)
          .sort();
        if (classes.length > 0) entry.cls = classes;

        const role = node.getAttribute('role');
        if (role) entry.role = role;

        if (tag === 'input' || tag === 'textarea' || tag === 'select') {
          const type = node.getAttribute('type') || 'text';
          const name = node.getAttribute('name') || node.getAttribute('placeholder') || '';
          entry.input = { type, name };
        }

        if (tag === 'a' && node.hasAttribute('href')) entry.hasHref = true;
        if (tag === 'button' || node.getAttribute('role') === 'button') entry.isButton = true;

        const children = [];
        for (const child of node.children) {
          const childEntry = walkNode(child, depth + 1);
          if (childEntry) children.push(childEntry);
        }
        if (children.length > 0) entry.children = children;

        return entry;
      }

      return walkNode(document.body, 0);
    }.toString();
  }

  /**
   * Browser-side script that extracts auth signals (presence only, never values).
   * Pass the returned string to page.evaluate().
   *
   * @returns {string}
   */
  static get authScript() {
    return function extractAuthSignals() {
      const signals = {};

      const cookieNames = document.cookie
        .split(';')
        .map(c => c.trim().split('=')[0].toLowerCase())
        .filter(Boolean);

      signals.hasCookie = cookieNames.some(n =>
        n.includes('session') ||
        n.includes('token')   ||
        n.includes('auth')    ||
        n.includes('jwt')     ||
        n.includes('user')
      );

      signals.hasLocalToken = Object.keys(localStorage).some(k =>
        k.toLowerCase().includes('token') ||
        k.toLowerCase().includes('jwt')   ||
        k.toLowerCase().includes('auth')
      );

      signals.hasLogout = !![...document.querySelectorAll('a, button')]
        .find(el => /log.?out|sign.?out/i.test(el.textContent));

      signals.hasUserMenu = !![...document.querySelectorAll('[aria-label], [data-testid]')]
        .find(el => /user|account|profile|avatar/i.test(
          el.getAttribute('aria-label') || el.getAttribute('data-testid') || ''
        ));

      return signals;
    }.toString();
  }

  /**
   * Normalize intercepted request URLs into a sorted, deduplicated endpoint list.
   * Dynamic path segments are replaced so /users/123/profile and /users/456/profile
   * collapse to the same endpoint.
   *
   * @param {string[]} requestUrls
   * @param {string}   baseUrl  Target origin
   * @returns {string[]}
   */
  extractEndpoints(requestUrls, baseUrl) {
    const seen = new Set();

    for (const raw of requestUrls) {
      try {
        const url  = new URL(raw);
        const base = new URL(baseUrl);

        if (url.origin !== base.origin) continue;

        const normalized = this._normalizePath(url.pathname);
        seen.add(`${url.pathname.startsWith('/api') ? 'api' : 'page'}:${normalized}`);
      } catch {
        // Ignore unparseable URLs
      }
    }

    return [...seen].sort();
  }

  /**
   * Strip URL parts that should not affect state identity.
   *
   * @param {StateTuple} tuple
   * @returns {object}
   */
  _normalize({ url, domSkeleton, authSignals, activeEndpoints }) {
    let normalizedUrl = url;

    try {
      const u = new URL(url);
      u.hash = '';
      for (const param of ['utm_source', 'utm_medium', 'utm_campaign', '_t', 'cb']) {
        u.searchParams.delete(param);
      }
      normalizedUrl = u.toString();
    } catch {
      // Keep original if unparseable
    }

    return {
      url:             normalizedUrl,
      domSkeleton,
      authSignals,
      activeEndpoints,
    };
  }

  /**
   * Replace dynamic path segments with placeholders.
   *
   * /users/123/profile  → /users/{id}/profile
   * /posts/abc-def-456  → /posts/{slug}
   *
   * @param {string} pathname
   * @returns {string}
   */
  _normalizePath(pathname) {
    return pathname
      .split('/')
      .map(segment => {
        if (!segment) return segment;
        if (/^\d+$/.test(segment)) return '{id}';
        if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)) return '{uuid}';
        if (/^[a-f0-9]{12,}$/i.test(segment)) return '{hash}';
        if (/^[a-z0-9-]+-\d+$/i.test(segment)) return '{slug}';
        return segment;
      })
      .join('/');
  }
}

module.exports = { StateHasher };

/**
 * @typedef {object} StateTuple
 * @property {string}   url
 * @property {object}   domSkeleton
 * @property {object}   authSignals
 * @property {string[]} activeEndpoints
 */
