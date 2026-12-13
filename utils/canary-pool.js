
'use strict';

const crypto = require('crypto');

const DEFAULT_TTL = 8;
const MAX_POOL_SIZE = 512;
const CONTEXT_WINDOW = 40;

function requireString(value, name) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`${name} must be a non-empty string`);
  }
}

class CanaryPool {
  /**
   * Tracks generated canary markers and records where they are observed.
   *
   * The pool stores marker metadata and sink observations. It does not
   * perform automatic taint tracking or determine whether a sink is
   * vulnerable.
   *
   * @param {object} [options]
   * @param {string} [options.prefix='WEXP']
   * @param {number} [options.ttl=8] State transitions before expiry
   * @param {number} [options.maxSize=512] Maximum registered entries
   */
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('Options must be an object');
    }

    const prefix = options.prefix ?? 'WEXP';
    const ttl = options.ttl ?? DEFAULT_TTL;
    const maxSize = options.maxSize ?? MAX_POOL_SIZE;

    requireString(prefix, 'Prefix');

    if (!Number.isSafeInteger(ttl) || ttl < 1) {
      throw new RangeError('TTL must be a positive safe integer');
    }

    if (!Number.isSafeInteger(maxSize) || maxSize < 1) {
      throw new RangeError('Maximum pool size must be a positive safe integer');
    }

    this.prefix = prefix;
    this.ttl = ttl;
    this.maxSize = maxSize;

    /** @type {Map<string, CanaryEntry>} */
    this._registry = new Map();

    this._seq = 0;
  }

  /**
   * Generate a marker for an injectable field.
   *
   * The field tag is a short identifier, not a unique fingerprint.
   * The sequence number distinguishes generated markers within this
   * pool instance.
   *
   * @param {string} field
   * @param {string} sourceUrl
   * @param {string} stateHash
   * @returns {string}
   */
  generate(field, sourceUrl, stateHash) {
    requireString(field, 'Field');
    requireString(sourceUrl, 'Source URL');
    requireString(stateHash, 'State hash');

    if (this._seq > Number.MAX_SAFE_INTEGER) {
      throw new RangeError('Canary sequence limit reached');
    }

    this._makeRoom();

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
   * Generate markers for multiple fields.
   *
   * @param {string[]} fields
   * @param {string} sourceUrl
   * @param {string} stateHash
   * @returns {{ field: string, canary: string }[]}
   */
  generateBatch(fields, sourceUrl, stateHash) {
    if (!Array.isArray(fields)) {
      throw new TypeError('Fields must be an array');
    }

    requireString(sourceUrl, 'Source URL');
    requireString(stateHash, 'State hash');

    for (const field of fields) {
      requireString(field, 'Field');
    }

    return fields.map(field => ({
      field,
      canary: this.generate(field, sourceUrl, stateHash),
    }));
  }

  /**
   * Advance the TTL of registered canaries by one state transition.
   *
   * Entries that expire without recorded hits are removed.
   * Entries with hits remain in the pool until clear() is called.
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
   * Attach a sink observation to a registered canary.
   *
   * The caller is responsible for confirming the marker was found
   * and supplying the relevant sink details.
   *
   * @param {string} canaryId
   * @param {SinkRecord} sink
   * @returns {boolean} Whether the canary exists in the registry
   */
  recordHit(canaryId, sink) {
    const entry = this._registry.get(canaryId);

    if (!entry) {
      return false;
    }

    if (!sink || typeof sink !== 'object' || Array.isArray(sink)) {
      throw new TypeError('Sink details must be an object');
    }

    entry.sinks.push({
      ...sink,
      hop: entry.sinks.length + 1,
      timestamp: Date.now(),
    });

    return true;
  }

  /**
   * Find exact, case-sensitive occurrences of registered canary IDs.
   *
   * Only the first occurrence of each ID is returned. This does not
   * decode, normalize or search for transformed versions of a marker.
   *
   * @param {string} text
   * @returns {{ id: string, context: string }[]}
   */
  scan(text) {
    if (typeof text !== 'string') {
      throw new TypeError('Text to scan must be a string');
    }

    if (text.length === 0 || this._registry.size === 0) {
      return [];
    }

    const hits = [];

    for (const id of this._registry.keys()) {
      const pos = text.indexOf(id);

      if (pos === -1) {
        continue;
      }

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

  /**
   * Return IDs currently retained in the pool.
   * This includes expired entries retained because they have hits.
   *
   * @returns {string[]}
   */
  activeIds() {
    return [...this._registry.keys()];
  }

  /**
   * Return entries with at least one recorded sink observation.
   *
   * @returns {CanaryEntry[]}
   */
  hits() {
    return [...this._registry.values()].filter(
      entry => entry.sinks.length > 0,
    );
  }

  /**
   * Retrieve an entry by its canary ID.
   *
   * @param {string} id
   * @returns {CanaryEntry|null}
   */
  get(id) {
    return this._registry.get(id) ?? null;
  }

  /** @returns {number} Number of registered entries */
  get size() {
    return this._registry.size;
  }

  /**
   * Export entries with recorded sink observations.
   *
   * Exporting does not remove entries from the pool.
   *
   * max_hops is retained for compatibility with the report schema;
   * its value represents the number of recorded sink observations,
   * not the number of navigation or application-state transitions.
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
        sinks: entry.sinks.map(sink => ({ ...sink })),
        max_hops: entry.sinks.length,

        // Indicates that the record contains a canary observation.
        // It is not a confirmed vulnerability verdict.
        interesting: true,
      }));
  }

  /**
   * Remove all registered entries.
   *
   * The sequence counter is retained to avoid reusing IDs within
   * this pool instance after it has been cleared.
   */
  clear() {
    this._registry.clear();
  }

  /**
   * Create room for another entry.
   *
   * The oldest entry without recorded hits is evicted first.
   * If every entry has recorded hits, generation is rejected rather
   * than silently discarding collected observations or exceeding
   * the configured entry limit.
   */
  _makeRoom() {
    if (this._registry.size < this.maxSize) {
      return;
    }

    if (!this._evictOldest()) {
      throw new Error(
        'Canary pool is full and all registered entries have recorded hits',
      );
    }
  }

  /**
   * Generate a short tag from the field and source URL.
   *
   * The tag is 16 bits long, so collisions between different
   * field/URL pairs are possible.
   *
   * @param {string} field
   * @param {string} url
   * @returns {string}
   */
  _fieldTag(field, url) {
    return crypto
      .createHash('sha256')
      .update(JSON.stringify([field, url]), 'utf8')
      .digest('hex')
      .slice(0, 4);
  }

  /**
   * Evict the oldest entry that has no recorded hits.
   *
   * Map iteration follows insertion order, so the first eligible
   * entry is the oldest one.
   *
   * @returns {boolean} Whether an entry was removed
   */
  _evictOldest() {
    for (const [id, entry] of this._registry) {
      if (entry.sinks.length === 0) {
        this._registry.delete(id);
        return true;
      }
    }

    return false;
  }
}

module.exports = {
  CanaryPool,
  CONTEXT_WINDOW,
};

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
 * @property {string} type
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
