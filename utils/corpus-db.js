'use strict';

const { DatabaseSync: Database } = require('node:sqlite');

/**
 * CorpusDB
 *
 * SQLite persistence layer for Web Explorer.
 * Every piece of data a session produces is stored here.
 *
 * Tables:
 *   states      — discovered application states (nodes in the state graph)
 *   edges       — transitions between states (coverage unit)
 *   actions     — per-state action queue with priority scores
 *   taint_flows — canary-to-sink data-flow records
 *   checkpoints — Playwright browser snapshots for backtracking
 *   anomalies   — HTTP errors, JS exceptions, timing anomalies
 *   bloom       — serialized BloomFilter for cross-session persistence
 *   sessions    — session metadata and final stats
 *
 * All methods are synchronous (node:sqlite DatabaseSync).
 * Prepared statements are compiled once in the constructor.
 */

class CorpusDB {
  /**
   * Open (or create) a corpus database at the given path.
   * Schema is created on first run; subsequent opens are idempotent.
   *
   * @param {string} [dbPath='./corpus.db']
   */
  constructor(dbPath = './corpus.db') {
    this._db = new Database(dbPath);
    this._db.exec('PRAGMA journal_mode = WAL');
    this._db.exec('PRAGMA foreign_keys = ON');
    this._db.exec('PRAGMA synchronous = NORMAL');

    this._sessionId = null;
    this._initSchema();
    this._prepareStatements();
  }

  /**
   * Start a new session for a target. Returns the session ID.
   * @param {string} targetUrl
   * @returns {number}
   */
  startSession(targetUrl) {
    const result = this._stmts.insertSession.run(targetUrl, Date.now());
    this._sessionId = result.lastInsertRowid;
    return this._sessionId;
  }

  /**
   * Close the current session and record final stats.
   * @param {object} stats
   */
  endSession(stats) {
    if (!this._sessionId) return;
    this._stmts.endSession.run(Date.now(), JSON.stringify(stats), this._sessionId);
  }

  /**
   * Upsert a state. On hash conflict, updates score and last_seen.
   * @param {object} params
   * @param {string} params.hash
   * @param {string} params.url
   * @param {object} params.domSkeleton
   * @param {object} params.authSignals
   * @param {string[]} params.activeEndpoints
   * @param {number} [params.score=1.0]
   */
  saveState({ hash, url, domSkeleton, authSignals, activeEndpoints, score = 1.0 }) {
    this._stmts.upsertState.run(
      hash,
      url,
      JSON.stringify(domSkeleton),
      JSON.stringify(authSignals),
      JSON.stringify(activeEndpoints),
      score,
      Date.now(),
    );
  }

  /**
   * @param {string} hash
   * @param {number} score
   */
  updateScore(hash, score) {
    this._stmts.updateScore.run(score, Date.now(), hash);
  }

  /**
   * Increment visit count when the explorer enters a state.
   * @param {string} hash
   */
  recordVisit(hash) {
    this._stmts.recordVisit.run(Date.now(), hash);
  }

  /**
   * States ordered by score descending.
   * @param {number} [limit=50]
   * @returns {StateRow[]}
   */
  getTopStates(limit = 50) {
    return this._stmts.topStates.all(limit).map(this._parseState);
  }

  /**
   * @param {string} hash
   * @returns {StateRow|null}
   */
  getState(hash) {
    const row = this._stmts.getState.get(hash);
    return row ? this._parseState(row) : null;
  }

  /** @returns {number} */
  stateCount() {
    return this._stmts.stateCount.get().n;
  }

  /**
   * Record an edge. Silently ignored if the edge already exists.
   * @param {string} fromHash
   * @param {string} actionType
   * @param {string} toHash
   * @param {object} [actionData={}]
   */
  saveEdge(fromHash, actionType, toHash, actionData = {}) {
    this._stmts.insertEdge.run(
      fromHash, actionType, toHash,
      JSON.stringify(actionData),
      Date.now(),
    );
  }

  /**
   * Outgoing edges from a state.
   * @param {string} fromHash
   * @returns {EdgeRow[]}
   */
  getEdges(fromHash) {
    return this._stmts.getEdges.all(fromHash).map(row => ({
      ...row,
      actionData: JSON.parse(row.action_data || '{}'),
    }));
  }

  /** @returns {number} */
  edgeCount() {
    return this._stmts.edgeCount.get().n;
  }

  /**
   * Register possible actions from a state.
   * Duplicates are ignored — safe to call on every visit.
   * @param {string} stateHash
   * @param {ActionDef[]} actions
   */
  saveActions(stateHash, actions) {
    this._db.exec('BEGIN');
    try {
      for (const act of actions) {
        this._stmts.insertAction.run(
          stateHash,
          act.selector,
          act.type,
          act.value ?? null,
          act.priority ?? 1.0,
        );
      }
      this._db.exec('COMMIT');
    } catch (err) {
      this._db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Highest-priority untried action for a state.
   * @param {string} stateHash
   * @returns {ActionRow|null}
   */
  nextAction(stateHash) {
    return this._stmts.nextAction.get(stateHash) ?? null;
  }

  /**
   * @param {number} actionId
   */
  markActionTried(actionId) {
    this._stmts.markActionTried.run(Date.now(), actionId);
  }

  /**
   * Mark an action exhausted (no new edges produced).
   * @param {number} actionId
   */
  markActionExhausted(actionId) {
    this._stmts.markActionExhausted.run(Date.now(), actionId);
  }

  /**
   * True when no pending actions remain.
   * @param {string} stateHash
   * @returns {boolean}
   */
  isDeadEnd(stateHash) {
    return this._stmts.pendingActionCount.get(stateHash).n === 0;
  }

  /**
   * Bulk-insert taint-flow records from CanaryPool.export().
   * @param {import('./canary-pool').TaintFlowRecord[]} flows
   */
  saveTaintFlows(flows) {
    this._db.exec('BEGIN');
    try {
      for (const r of flows) {
        this._stmts.insertTaintFlow.run(
          r.canary_id,
          JSON.stringify(r.source),
          JSON.stringify(r.sinks),
          r.max_hops,
          Date.now(),
        );
      }
      this._db.exec('COMMIT');
    } catch (err) {
      this._db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * All taint flows, deepest first.
   * @returns {TaintFlowRow[]}
   */
  getTaintFlows() {
    return this._stmts.allTaintFlows.all().map(row => ({
      canaryId:  row.canary_id,
      source:    JSON.parse(row.source),
      sinks:     JSON.parse(row.sinks),
      maxHops:   row.max_hops,
      timestamp: row.discovered_at,
    }));
  }

  /**
   * Save a Playwright storage-state snapshot for backtracking.
   * storageState = page.context().storageState()
   *
   * @param {string} stateHash
   * @param {object} storageState
   * @param {number} depth
   * @returns {number} checkpointId
   */
  saveCheckpoint(stateHash, storageState, depth) {
    const result = this._stmts.insertCheckpoint.run(
      stateHash, JSON.stringify(storageState), depth, Date.now(),
    );
    return result.lastInsertRowid;
  }

  /**
   * Most recent checkpoint for a state.
   * @param {string} stateHash
   * @returns {{ id: number, storageState: object, depth: number }|null}
   */
  getCheckpoint(stateHash) {
    const row = this._stmts.getCheckpoint.get(stateHash);
    if (!row) return null;
    return { id: row.id, storageState: JSON.parse(row.storage_state), depth: row.depth };
  }

  /**
   * @param {number} checkpointId
   */
  deleteCheckpoint(checkpointId) {
    this._stmts.deleteCheckpoint.run(checkpointId);
  }

  /**
   * Record an anomaly (error, crash, timing spike, unexpected redirect).
   * @param {object} params
   * @param {string} params.stateHash
   * @param {object} params.actionData
   * @param {string} params.type
   * @param {string} params.detail
   * @param {string} params.url
   * @param {number} [params.statusCode]
   * @param {number} [params.responseTime]
   */
  saveAnomaly({ stateHash, actionData, type, detail, url, statusCode, responseTime }) {
    this._stmts.insertAnomaly.run(
      stateHash,
      JSON.stringify(actionData || {}),
      type, detail, url,
      statusCode ?? null,
      responseTime ?? null,
      Date.now(),
    );
  }

  /**
   * @returns {AnomalyRow[]}
   */
  getAnomalies() {
    return this._stmts.allAnomalies.all().map(row => ({
      ...row,
      actionData: JSON.parse(row.action_data || '{}'),
    }));
  }

  /**
   * Persist a serialized BloomFilter for a target.
   * Replaces any existing snapshot for the same URL.
   * @param {string} targetUrl
   * @param {import('./bloom-filter').SerializedFilter} data
   */
  saveBloomFilter(targetUrl, data) {
    this._stmts.upsertBloom.run(targetUrl, JSON.stringify(data), Date.now());
  }

  /**
   * Restore a BloomFilter snapshot from a previous session.
   * @param {string} targetUrl
   * @returns {import('./bloom-filter').SerializedFilter|null}
   */
  loadBloomFilter(targetUrl) {
    const row = this._stmts.getBloom.get(targetUrl);
    return row ? JSON.parse(row.data) : null;
  }

  /**
   * Current session statistics.
   * @returns {SessionStats}
   */
  getStats() {
    return {
      states:      this.stateCount(),
      edges:       this.edgeCount(),
      taintFlows:  this._stmts.taintFlowCount.get().n,
      anomalies:   this._stmts.anomalyCount.get().n,
      checkpoints: this._stmts.checkpointCount.get().n,
    };
  }

  /** Close the database connection. */
  close() {
    this._db.close();
  }

  _initSchema() {
    this._db.exec(`
      CREATE TABLE IF NOT EXISTS states (
        hash         TEXT    PRIMARY KEY,
        url          TEXT    NOT NULL,
        dom_skeleton TEXT    NOT NULL,
        auth_signals TEXT    NOT NULL,
        endpoints    TEXT    NOT NULL,
        score        REAL    DEFAULT 1.0,
        visit_count  INTEGER DEFAULT 0,
        first_seen   INTEGER NOT NULL,
        last_seen    INTEGER
      );

      CREATE TABLE IF NOT EXISTS edges (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        from_hash     TEXT    NOT NULL,
        action_type   TEXT    NOT NULL,
        to_hash       TEXT    NOT NULL,
        action_data   TEXT,
        discovered_at INTEGER NOT NULL,
        UNIQUE(from_hash, action_type, to_hash)
      );

      CREATE TABLE IF NOT EXISTS actions (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        state_hash  TEXT    NOT NULL,
        selector    TEXT    NOT NULL,
        action_type TEXT    NOT NULL,
        value       TEXT,
        priority    REAL    DEFAULT 1.0,
        status      TEXT    DEFAULT 'pending',
        tried_count INTEGER DEFAULT 0,
        last_tried  INTEGER,
        UNIQUE(state_hash, selector, action_type)
      );

      CREATE TABLE IF NOT EXISTS taint_flows (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        canary_id     TEXT    NOT NULL UNIQUE,
        source        TEXT    NOT NULL,
        sinks         TEXT    NOT NULL,
        max_hops      INTEGER NOT NULL,
        discovered_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS checkpoints (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        state_hash    TEXT    NOT NULL,
        storage_state TEXT    NOT NULL,
        depth         INTEGER NOT NULL,
        created_at    INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS anomalies (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        state_hash    TEXT    NOT NULL,
        action_data   TEXT,
        anomaly_type  TEXT    NOT NULL,
        detail        TEXT,
        url           TEXT,
        status_code   INTEGER,
        response_time INTEGER,
        discovered_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS bloom (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT    NOT NULL UNIQUE,
        data       TEXT    NOT NULL,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT    NOT NULL,
        started_at INTEGER NOT NULL,
        ended_at   INTEGER,
        stats      TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_edges_from        ON edges(from_hash);
      CREATE INDEX IF NOT EXISTS idx_actions_queue     ON actions(state_hash, status, priority DESC);
      CREATE INDEX IF NOT EXISTS idx_states_score      ON states(score DESC);
      CREATE INDEX IF NOT EXISTS idx_checkpoints_state ON checkpoints(state_hash, created_at DESC);
    `);
  }

  _prepareStatements() {
    const db = this._db;
    this._stmts = {
      insertSession: db.prepare(
        'INSERT INTO sessions (target_url, started_at) VALUES (?, ?)'
      ),
      endSession: db.prepare(
        'UPDATE sessions SET ended_at = ?, stats = ? WHERE id = ?'
      ),

      upsertState: db.prepare(`
        INSERT INTO states (hash, url, dom_skeleton, auth_signals, endpoints, score, first_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(hash) DO UPDATE SET score = excluded.score, last_seen = excluded.first_seen
      `),
      updateScore: db.prepare(
        'UPDATE states SET score = ?, last_seen = ? WHERE hash = ?'
      ),
      recordVisit: db.prepare(
        'UPDATE states SET visit_count = visit_count + 1, last_seen = ? WHERE hash = ?'
      ),
      topStates:  db.prepare('SELECT * FROM states ORDER BY score DESC LIMIT ?'),
      getState:   db.prepare('SELECT * FROM states WHERE hash = ?'),
      stateCount: db.prepare('SELECT COUNT(*) AS n FROM states'),

      insertEdge: db.prepare(`
        INSERT OR IGNORE INTO edges (from_hash, action_type, to_hash, action_data, discovered_at)
        VALUES (?, ?, ?, ?, ?)
      `),
      getEdges:  db.prepare('SELECT * FROM edges WHERE from_hash = ?'),
      edgeCount: db.prepare('SELECT COUNT(*) AS n FROM edges'),

      insertAction: db.prepare(`
        INSERT OR IGNORE INTO actions (state_hash, selector, action_type, value, priority)
        VALUES (?, ?, ?, ?, ?)
      `),
      nextAction: db.prepare(
        "SELECT * FROM actions WHERE state_hash = ? AND status = 'pending' ORDER BY priority DESC, id ASC LIMIT 1"
      ),
      markActionTried: db.prepare(
        "UPDATE actions SET status = 'tried', tried_count = tried_count + 1, last_tried = ? WHERE id = ?"
      ),
      markActionExhausted: db.prepare(
        "UPDATE actions SET status = 'exhausted', tried_count = tried_count + 1, last_tried = ? WHERE id = ?"
      ),
      pendingActionCount: db.prepare(
        "SELECT COUNT(*) AS n FROM actions WHERE state_hash = ? AND status = 'pending'"
      ),

      insertTaintFlow: db.prepare(`
        INSERT OR IGNORE INTO taint_flows (canary_id, source, sinks, max_hops, discovered_at)
        VALUES (?, ?, ?, ?, ?)
      `),
      allTaintFlows:  db.prepare(
        'SELECT * FROM taint_flows ORDER BY max_hops DESC, discovered_at ASC'
      ),
      taintFlowCount: db.prepare('SELECT COUNT(*) AS n FROM taint_flows'),

      insertCheckpoint: db.prepare(
        'INSERT INTO checkpoints (state_hash, storage_state, depth, created_at) VALUES (?, ?, ?, ?)'
      ),
      getCheckpoint: db.prepare(
        'SELECT * FROM checkpoints WHERE state_hash = ? ORDER BY created_at DESC LIMIT 1'
      ),
      deleteCheckpoint: db.prepare('DELETE FROM checkpoints WHERE id = ?'),
      checkpointCount:  db.prepare('SELECT COUNT(*) AS n FROM checkpoints'),

      insertAnomaly: db.prepare(`
        INSERT INTO anomalies (state_hash, action_data, anomaly_type, detail, url, status_code, response_time, discovered_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `),
      allAnomalies: db.prepare('SELECT * FROM anomalies ORDER BY discovered_at DESC'),
      anomalyCount: db.prepare('SELECT COUNT(*) AS n FROM anomalies'),

      upsertBloom: db.prepare(`
        INSERT INTO bloom (target_url, data, created_at) VALUES (?, ?, ?)
        ON CONFLICT(target_url) DO UPDATE SET data = excluded.data, created_at = excluded.created_at
      `),
      getBloom: db.prepare('SELECT data FROM bloom WHERE target_url = ?'),
    };
  }

  _parseState(row) {
    return {
      hash:        row.hash,
      url:         row.url,
      domSkeleton: JSON.parse(row.dom_skeleton),
      authSignals: JSON.parse(row.auth_signals),
      endpoints:   JSON.parse(row.endpoints),
      score:       row.score,
      visitCount:  row.visit_count,
      firstSeen:   row.first_seen,
      lastSeen:    row.last_seen,
    };
  }
}

module.exports = { CorpusDB };

/**
 * @typedef {object} StateRow
 * @property {string}   hash
 * @property {string}   url
 * @property {object}   domSkeleton
 * @property {object}   authSignals
 * @property {string[]} endpoints
 * @property {number}   score
 * @property {number}   visitCount
 * @property {number}   firstSeen
 * @property {number}   lastSeen
 */

/**
 * @typedef {object} ActionDef
 * @property {string} selector
 * @property {string} type
 * @property {string} [value]
 * @property {number} [priority]
 */

/**
 * @typedef {object} SessionStats
 * @property {number} states
 * @property {number} edges
 * @property {number} taintFlows
 * @property {number} anomalies
 * @property {number} checkpoints
 */
