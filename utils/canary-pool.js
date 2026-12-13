
'use strict';

const crypto = require('crypto');

const DEFAULT_TTL = 8;
const MAX_POOL_SIZE = 512;
const CONTEXT_WINDOW = 40;

class CanaryPool {
  /**
   * @param {object} [options]
   * @param {string} [options.prefix='WEXP']
   * @param {number} [options.ttl=8]
   * @param {number} [options.maxSize=512]
   */
  constructor(options = {}) {
    this.prefix = options.prefix ?? 'WEXP';
    this.ttl = options.ttl ?? DEFAULT_TTL;
    this.maxSize = options.maxSize ?? MAX_POOL_SIZE;

    /** @type {Map<string, CanaryEntry>} */
    this._registry = new Map();
    this._seq = 0;
  }

  /**
   * Generate a canary for one injectable field.
   *
   * @param {string} field
   * @param {string} sourceUrl
   * @param {string} stateHash
   * @returns {string}
   */
  generate(field, sourceUrl, stateHash) {
    if (
      this._registry.size >= this.maxSize &&
      !this._evictOldest()
    ) {
      throw new Error('Canary pool is full and no entry can be evicted');
    }

    const tag = this._fieldTag(field, sourceUrl);
    const seq = String(this._seq++).padStart(4, '0');
    const id = `${this.prefix}_${tag}_${seq}`;

    this._registry.set(id, {
      id,
      field,
      sourceUrl,
      stateHash,
      createdAt: Date.now(),
      hopsRemaining: this.ttl,
      sinks: [],
    });

    return id;
  }

  /**
   * Generate canaries for multiple fields.
   *
   * @param {string[]} fields
   * @param {string} sourceUrl
   * @param {string} stateHash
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
   * Entries without hits are discarded at TTL=0.
   * Entries with hits are retained until the pool is cleared.
   *
   * Call once per state transition.
   */
  tick() {
    for (const [id, entry] of this._registry) {
      if (entry.hopsRemaining > 0) {
        entry.hopsRemaining--;
      }

      if (entry.hopsRemaining === 0 && entry.sinks.length === 0) {
        this._registry.delete(id);
      }
    }
  }

  /**
   * Record a sink observation for a canary.
   *
   * @param {string} canaryId
   * @param {SinkRecord} sink
   * @returns {boolean}
   */
  recordHit(canaryId, sink) {
    const entry = this._registry.get(canaryId);
    if (!entry) return false;

    entry.sinks.push({
      ...sink,
      hop: entry.sinks.length + 1,
      timestamp: Date.now(),
    });

    return true;
  }

  /**
   * Scan text for exact matches of registered canary IDs.
   * Returns matching IDs and their surrounding context.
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

      const start = Math.max(0, pos - CONTEXT_WINDOW);
      const end = Math.min(
        text.length,
        pos + id.length + CONTEXT_WINDOW,
      );

      const context = text
        .slice(start, end)
        .replace(/\s+/g, ' ')
        .trim();

      hits.push({ id, context });
    }

    return hits;
  }

  /** @returns {string[]} */
  activeIds() {
    return [...this._registry.keys()];
  }

  /** @returns {CanaryEntry[]} */
  hits() {
    return [...this._registry.values()].filter(
      entry => entry.sinks.length > 0,
    );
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
   * Export records for entries that produced at least one hit.
   *
   * max_hops represents the number of recorded sink observations,
   * not measured application traversal distance.
   *
   * @returns {TaintFlowRecord[]}
   */
  export() {
    return [...this._registry.values()]
      .filter(entry => entry.sinks.length > 0)
      .map(entry => ({
        canary_id: entry.id,
        source: {
          field: entry.field,
          url: entry.sourceUrl,
          state_hash: entry.stateHash,
        },
        sinks: entry.sinks,
        max_hops: entry.sinks.length,
        interesting: true,
      }));
  }

  /** Remove all entries and reset the sequence counter. */
  clear() {
    this._registry.clear();
    this._seq = 0;
  }

  /**
   * Generate a short tag from the field name and URL.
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
   * Evict the entry nearest to expiry that has no recorded hits.
   *
   * @returns {boolean} Whether an entry was removed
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

    if (evictId !== null) {
      this._registry.delete(evictId);
      return true;
    }

    return false;
  }
}

module.exports = { CanaryPool, CONTEXT_WINDOW };

/**
 * @typedef {object} CanaryEntry
 * @property {string} id
 * @property {string} field
 * @property {string} sourceUrl
 * @property {string} stateHash
 * @property {number} createdAt
 * @property {number} hopsRemaining
 * @property {SinkRecord[]} sinks
 */

/**
 * @typedef {object} SinkRecord
 * @property {number} hop
 * @property {number} timestamp
 * @property {'html_reflection'|'url_reflection'|'header_reflection'|'api_propagation'|'storage_persistence'|'error_leak'|'dom_injection'} type
 * @property {string} location
 * @property {string} url
 * @property {string} context
 * @property {string} vuln_signal
 */

/**
 * @typedef {object} TaintFlowRecord
 * @property {string} canary_id
 * @property {object} source
 * @property {string} source.field
 * @property {string} source.url
 * @property {string} source.state_hash
 * @property {SinkRecord[]} sinks
 * @property {number} max_hops
 * @property {boolean} interesting
 */
