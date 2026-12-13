
'use strict';

const crypto = require('crypto');
const { constants: bufferConstants } = require('buffer');

const DEFAULT_SIZE = 524288; // 64 KiB
const DEFAULT_HASH_COUNT = 7;

class BloomFilter {
  /**
   * A fixed-size probabilistic set.
   *
   * A negative lookup is definitive: the item has not been added.
   * A positive lookup means the item may have been added.
   *
   * False positives are possible, but items successfully added to this
   * filter will not produce false negatives.
   *
   * @param {object} [options]
   * @param {number} [options.size=524288] Number of bits
   * @param {number} [options.hashCount=7] Number of hash positions
   */
  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('Options must be an object');
    }

    const size = options.size ?? DEFAULT_SIZE;
    const hashCount = options.hashCount ?? DEFAULT_HASH_COUNT;

    if (!Number.isSafeInteger(size) || size <= 0) {
      throw new RangeError('Size must be a positive safe integer');
    }

    if (!Number.isSafeInteger(hashCount) || hashCount <= 0 || hashCount > size) {
      throw new RangeError('Hash count must be a positive integer no greater than size');
    }

    const byteLength = Math.ceil(size / 8);

    if (byteLength > bufferConstants.MAX_LENGTH) {
      throw new RangeError('Requested filter size exceeds the maximum Buffer length');
    }

    this._size = size;
    this._hashCount = hashCount;
    this._bits = Buffer.alloc(byteLength);
    this._count = 0;
  }

  /**
   * Calculate the filter dimensions for an expected capacity and
   * target false positive rate.
   *
   * @param {number} n Expected number of distinct items
   * @param {number} p Target false positive rate (0 < p < 1)
   * @returns {BloomFilter}
   */
  static optimal(n, p) {
    if (!Number.isSafeInteger(n) || n <= 0) {
      throw new RangeError('Expected item count must be a positive safe integer');
    }

    if (!Number.isFinite(p) || p <= 0 || p >= 1) {
      throw new RangeError('False positive rate must be between 0 and 1');
    }

    const log2 = Math.log(2);
    const size = Math.ceil(-n * Math.log(p) / (log2 * log2));
    const hashCount = Math.max(1, Math.ceil((size / n) * log2));

    return new BloomFilter({ size, hashCount });
  }

  /**
   * Add an item to the filter.
   *
   * Each call increments the insertion count, even when the item
   * has already been added.
   *
   * @param {string} item
   */
  add(item) {
    this._addPositions(this._positions(item));
  }

  /**
   * Check whether an item might be present.
   *
   * false = definitely absent
   * true  = possibly present
   *
   * @param {string} item
   * @returns {boolean}
   */
  has(item) {
    return this._hasPositions(this._positions(item));
  }

  /**
   * Add an item only when the filter reports it as absent.
   *
   * Returns true when at least one required bit was previously unset.
   * Returns false when all required bits were already set.
   *
   * A false result does not prove that the item was previously added:
   * it may be a false positive.
   *
   * @param {string} item
   * @returns {boolean}
   */
  addIfNew(item) {
    const positions = this._positions(item);

    if (this._hasPositions(positions)) {
      return false;
    }

    this._addPositions(positions);
    return true;
  }

  /**
   * Build an edge key from its source state, action and destination state.
   *
   * Components must not contain ':' because it is used as the separator.
   *
   * @param {string} fromHash
   * @param {string} actionType
   * @param {string} toHash
   * @returns {string}
   */
  static edgeKey(fromHash, actionType, toHash) {
    const parts = [fromHash, actionType, toHash];

    for (const part of parts) {
      if (typeof part !== 'string' || part.includes(':')) {
        throw new TypeError('Edge key components must be strings without colons');
      }
    }

    return parts.join(':');
  }

  /**
   * Number of successful insertion operations.
   *
   * This is not necessarily the number of distinct items:
   * add() also increments the count for repeated items.
   *
   * @returns {number}
   */
  get count() {
    return this._count;
  }

  /**
   * Estimate the false positive rate using the standard Bloom filter formula.
   *
   * The estimate assumes distinct insertions and approximately uniform
   * hash distribution. Repeated add() calls can make it overstate the rate.
   *
   * @returns {number}
   */
  falsePositiveRate() {
    const exponent = -this._hashCount * this._count / this._size;

    return Math.pow(
      1 - Math.exp(exponent),
      this._hashCount,
    );
  }

  /**
   * Return the fraction of usable bits that are set.
   *
   * @returns {number}
   */
  loadFactor() {
    let setBits = 0;

    for (const byte of this._bits) {
      let bits = byte;

      // Remove the lowest set bit on each iteration.
      while (bits !== 0) {
        setBits++;
        bits &= bits - 1;
      }
    }

    return setBits / this._size;
  }

  /**
   * Check whether the filter's load factor exceeds a threshold.
   *
   * @param {number} [threshold=0.5]
   * @returns {boolean}
   */
  isSaturated(threshold = 0.5) {
    if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
      throw new RangeError('Threshold must be between 0 and 1');
    }

    return this.loadFactor() > threshold;
  }

  /**
   * Return a plain object suitable for storage.
   *
   * @returns {SerializedFilter}
   */
  serialize() {
    return {
      size: this._size,
      hashCount: this._hashCount,
      count: this._count,
      bits: this._bits.toString('base64'),
    };
  }

  /**
   * Restore a filter from serialized data.
   *
   * @param {SerializedFilter} data
   * @returns {BloomFilter}
   */
  static deserialize(data) {
    if (!data || typeof data !== 'object') {
      throw new TypeError('Serialized filter data must be an object');
    }

    const filter = new BloomFilter({
      size: data.size,
      hashCount: data.hashCount,
    });

    if (!Number.isSafeInteger(data.count) || data.count < 0) {
      throw new RangeError('Serialized count must be a non-negative safe integer');
    }

    if (typeof data.bits !== 'string') {
      throw new TypeError('Serialized bit array must be a Base64 string');
    }

    const bits = Buffer.from(data.bits, 'base64');

    if (
      bits.length !== filter._bits.length ||
      bits.toString('base64') !== data.bits
    ) {
      throw new Error('Invalid serialized bit array');
    }

    // Reject data that sets padding bits outside the configured filter size.
    const remainder = filter._size % 8;

    if (remainder !== 0) {
      const allowedMask = (1 << remainder) - 1;
      const lastByte = bits[bits.length - 1];

      if ((lastByte & ~allowedMask) !== 0) {
        throw new Error('Serialized bit array contains out-of-range bits');
      }
    }

    filter._bits = bits;
    filter._count = data.count;

    return filter;
  }

  /**
   * Calculate the bit positions for an item using double hashing.
   *
   * One SHA-256 operation is used to derive the two initial hash values.
   *
   * @param {string} item
   * @returns {number[]}
   */
  _positions(item) {
    if (typeof item !== 'string') {
      throw new TypeError('Bloom filter items must be strings');
    }

    const digest = crypto.createHash('sha256').update(item, 'utf8').digest();

    const firstHash = digest.readUInt32BE(0) % this._size;
    const step = digest.readUInt32BE(4) % this._size;

    const positions = new Array(this._hashCount);
    let position = firstHash;

    for (let i = 0; i < this._hashCount; i++) {
      positions[i] = position;
      position = (position + step) % this._size;
    }

    return positions;
  }

  /**
   * Check whether all supplied positions are already set.
   *
   * @param {number[]} positions
   * @returns {boolean}
   */
  _hasPositions(positions) {
    for (const pos of positions) {
      const byteIndex = Math.floor(pos / 8);
      const mask = 1 << (pos % 8);

      if ((this._bits[byteIndex] & mask) === 0) {
        return false;
      }
    }

    return true;
  }

  /**
   * Set the supplied positions and update the insertion count.
   *
   * @param {number[]} positions
   */
  _addPositions(positions) {
    for (const pos of positions) {
      const byteIndex = Math.floor(pos / 8);
      const mask = 1 << (pos % 8);

      this._bits[byteIndex] |= mask;
    }

    this._count++;
  }
}

module.exports = { BloomFilter };

/**
 * @typedef {object} SerializedFilter
 * @property {number} size
 * @property {number} hashCount
 * @property {number} count
 * @property {string} bits Base64-encoded bit array
 */
