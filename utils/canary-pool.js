'use strict';

const crypto = require('crypto');

/**
 * CanaryPool
 *
 * Manages canary markers injected into application inputs to trace data flow.
 *
 * Lifecycle:
 *   generate()   → canary string to inject into a field
 *   tick()       → call once per state transition; expires unused canaries
 *   recordHit()  → call when a canary is found in a sink
 *   export()     → taint-flow records for the report
 *
 * Format: WEXP_<field_tag>_<seq>
 *   field_tag = first 4 hex chars of sha256(field + url)
 *   seq       = zero-padded global sequence number
 *
 * Example: WEXP_3f7a_0012
 */

const DEFAULT_TTL    = 8;   // state transitions before expiry
const MAX_POOL_SIZE  = 512; // hard cap — evict nearest-to-expiry on overflow
const CONTEXT_WINDOW = 40;  // chars of surrounding text captured on hit

class CanaryPool {
  /**
   * @param {object} [options]
   * @param {string} [options.prefix='WEXP']
   * @param {number} [options.ttl=8]
   * @param {number} [options.maxSize=512]
   */
  constructor(options = {}) {
    this.prefix  = options.prefix  ?? 'WEXP';
    this.ttl     = options.ttl     ?? DEFAULT_TTL;
    this.maxSize = options.maxSize ?? MAX_POOL_SIZE;

    /** @type {Map<string, CanaryEntry>} */
    this._registry = new Map();
    this._seq      = 0;
  }

  /**
   * Generate a canary for one injectable field.
   *
   * @param {string} field     Field name or selector
   * @param {string} sourceUrl URL where the field lives
   * @param {string} stateHash State fingerprint at generation time
   * @returns {string} Canary string to inject
   */
  generate(field, sourceUrl, stateHash) {
    if (this._registry.size >= this.maxSize) {
      this._evictOldest();
    }

    const tag = this._fieldTag(field, sourceUrl);
    const seq = String(this._seq++).padStart(4, '0');
    const id  = `${this.prefix}_${tag}_${seq}`;

    this._registry.set(id, {
      id,
      field,
      sourceUrl,
      stateHash,
      createdAt:     Date.now(),
      hopsRemaining: this.ttl,
      sinks:         [],
    });

    return id;
  }

  /**
   * Generate canaries for multiple fields.
   *
   * @param {string[]} fields
   * @param {string}   sourceUrl
   * @param {string}   stateHash
   * @returns {{ field: string, canary: string }[]}
   */
  generateBatch(fields, sourceUrl, stateHash) {
    return fields.map(field => ({
      field,
      canary: this.generate(field, sourceUrl, stateHash),
    }));
  }

  /**
   * Advance all canaries by one state transition.
   * Entries with no hits are discarded at TTL=0; entries with hits are retained until export.
   * Call exactly once per state transition.
   */
  tick() {
    for (const [id, entry] of this._registry) {
      entry.hopsRemaining -= 1;

      if (entry.hopsRemaining <= 0 && entry.sinks.length === 0) {
        this._registry.delete(id);
      }
    }
  }

  /**
   * Record a sink hit. Call from the sink-scanner when a canary appears
   * in a response, request, DOM node, header, or storage value.
   *
   * @param {string}     canaryId
   * @param {SinkRecord} sink
   * @returns {boolean} false if canaryId is not registered
   */
  recordHit(canaryId, sink) {
    const entry = this._registry.get(canaryId);
    if (!entry) return false;

    entry.sinks.push({
      hop:       entry.sinks.length + 1,
      timestamp: Date.now(),
      ...sink,
    });

    return true;
  }

  /**
   * Scan text for any active canary. Returns matching IDs plus surrounding context.
   * Intended for every observable string: response body, URL, headers, DOM text,
   * storage values, error messages.
   *
   * @param {string} text
   * @returns {{ id: string, context: string }[]}
   */
  scan(text) {
    if (!text || this._registry.size === 0) return [];

    const hits = [];

    for (const id of this._registry.keys()) {
      const pos = text.indexOf(id);
      if (pos === -1) continue;

      const start   = Math.max(0, pos - CONTEXT_WINDOW);
      const end     = Math.min(text.length, pos + id.length + CONTEXT_WINDOW);
      const context = text.slice(start, end).replace(/\s+/g, ' ').trim();

      hits.push({ id, context });
    }

    return hits;
  }

  /** @returns {string[]} */
  activeIds() {
    return [...this._registry.keys()];
  }

  /** Entries that produced at least one hit */
  hits() {
    return [...this._registry.values()].filter(e => e.sinks.length > 0);
  }

  /**
   * @param {string} id
   * @returns {CanaryEntry|null}
   */
  get(id) {
    return this._registry.get(id) ?? null;
  }

  /** @returns {number} */
  get size() {
    return this._registry.size;
  }

  /**
   * Taint-flow records for entries that produced hits.
   * Shape matches TaintFlowRecord for the report generator.
   *
   * @returns {TaintFlowRecord[]}
   */
  export() {
    return [...this._registry.values()]
      .filter(e => e.sinks.length > 0)
      .map(e => ({
        canary_id: e.id,
        source: {
          field:      e.field,
          url:        e.sourceUrl,
          state_hash: e.stateHash,
        },
        sinks:       e.sinks,
        max_hops:    e.sinks.length,
        interesting: true,
      }));
  }

  /** Wipe all entries — call between target sessions. */
  clear() {
    this._registry.clear();
    this._seq = 0;
  }

  /**
   * 4-char hex tag from field name + URL.
   * Same field on the same page always yields the same tag.
   *
   * @param {string} field
   * @param {string} url
   * @returns {string}
   */
  _fieldTag(field, url) {
    return crypto
      .createHash('sha256')
      .update(`${field}:${url}`)
      .digest('hex')
      .slice(0, 4);
  }

  /**
   * Evict the active canary nearest to expiry that has no hits.
   * Called when the pool reaches maxSize.
   */
  _evictOldest() {
    let minHops = Infinity;
    let evictId = null;

    for (const [id, entry] of this._registry) {
      if (entry.sinks.length === 0 && entry.hopsRemaining < minHops) {
        minHops = entry.hopsRemaining;
        evictId = id;
      }
    }

    if (evictId) this._registry.delete(evictId);
  }
}

module.exports = { CanaryPool, CONTEXT_WINDOW };

/**
 * @typedef {object} CanaryEntry
 * @property {string}       id
 * @property {string}       field
 * @property {string}       sourceUrl
 * @property {string}       stateHash
 * @property {number}       createdAt
 * @property {number}       hopsRemaining
 * @property {SinkRecord[]} sinks
 */

/**
 * @typedef {object} SinkRecord
 * @property {number} hop
 * @property {number} timestamp
 * @property {'html_reflection'|'url_reflection'|'header_reflection'|'api_propagation'|'storage_persistence'|'error_leak'|'dom_injection'} type
 * @property {string} location    Human-readable location
 * @property {string} url         URL of the response/request containing the canary
 * @property {string} context     Surrounding text
 * @property {string} vuln_signal Inferred vulnerability class
 */

/**
 * @typedef {object} TaintFlowRecord
 * @property {string}       canary_id
 * @property {object}       source
 * @property {string}       source.field
 * @property {string}       source.url
 * @property {string}       source.state_hash
 * @property {SinkRecord[]} sinks
 * @property {number}       max_hops
 * @property {boolean}      interesting
 */
