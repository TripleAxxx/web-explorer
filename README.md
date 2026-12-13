# Web Explorer
### A Feedback-Guided Web Application Fuzzer

---

## What It Is

Web Explorer is a black-box web application fuzzer that borrows core ideas from coverage-guided binary fuzzers — specifically AFL++ — and adapts them for web targets where source code and binary instrumentation are unavailable.

It does two things simultaneously:

- **Maps how an application behaves** by exploring state transitions (control flow)
- **Traces where your input goes** by injecting canary markers and watching where they surface (data flow)

Both systems feed into a shared feedback engine that decides what to explore next, prioritizing paths and inputs that produce genuinely new information over ones that have already been seen.

The goal is systematic discovery of application behavior — authentication logic, hidden routes, input handling, error conditions — rather than brute-force scanning. It is designed for authorized bug bounty assessments and penetration tests against web applications and SPAs.

---

## The Problem It Solves

Most web security tools fall into one of two categories:

**Scanners** (Nikto, nuclei, ZAP) fire predefined payloads at known endpoints. They're fast but blind — they can only find what they were built to look for. They don't understand application state.

**Crawlers** (Burp's spider, katana) map surface area but don't fuzz. They record what exists, not what happens when you push against it.

Neither explores the *state space* of an application — what happens after login, after a specific sequence of actions, after triggering an unusual code path. That's where real vulnerabilities tend to live.

Web Explorer treats the application as a state machine and tries to map it exhaustively, guided by feedback from what it discovers along the way.

---

## Core Concepts

### State

A state is a unique fingerprint of the application at a point in time:

```
state = hash(URL + DOM skeleton + auth signals + relevant storage)
```

Two pages at the same URL but with different authentication contexts are different states. Two DOM trees with the same visible structure but different underlying markup are different states. The fingerprint is designed to be sensitive enough to catch meaningful differences but stable enough to avoid false uniqueness from timestamps or dynamic IDs.

### Edge

An edge is a transition between two states triggered by an action:

```
edge = (from_state, action_type, to_state)
```

Tracking edges — not just visited states — is the key insight borrowed from AFL++. The same state reached via two different paths can behave differently. An edge captures the *path*, not just the destination.

### Canary

A canary is a unique marker injected into an input to trace where that input travels:

```
WEXP_<field_hash>_<sequence>
```

Each injectable field gets its own canary. When a canary appears somewhere unexpected — a response body, a subsequent API request, an error message, a redirect URL — that's a taint hit. Multiple appearances across multiple requests is a taint chain.

---

## How It Works

### Phase 1 — Seed Harvesting

Before any dynamic exploration, Web Explorer performs static analysis of the target:

- Enumerates all forms, input fields, buttons, links, and interactive elements
- Identifies JavaScript event handlers and dynamic routes
- Detects the tech stack (framework, auth mechanism, API style)
- Builds an initial action set — the seed corpus

This is the equivalent of AFL++'s initial corpus before fuzzing begins.

### Phase 2 — State Exploration (Control Flow)

The state explorer drives a headless browser through the application using the action set. For every action taken:

1. A state fingerprint is computed before and after
2. The edge `(from, action, to)` is checked against the coverage set
3. If the edge is new, the new state is added to the exploration queue with a high priority score
4. If the edge is already seen, the action is deprioritized

When no new edges can be found from the current state — a dead end — the explorer backtracks to the last checkpoint and tries a different branch.

This is DFS with priority-weighted backtracking. The checkpoint stack holds full browser snapshots (cookies, storage, session) so restoration is exact, not approximate.

### Phase 3 — Taint Tracking (Data Flow)

Running in parallel with state exploration, the taint tracker instruments every action that injects data:

1. A canary is assigned to each field before the action fires
2. All subsequent network requests, responses, DOM mutations, and storage changes are monitored for that canary
3. Each appearance is recorded as a taint sink with context (what type of sink, what URL, how many hops from the source)
4. Multi-hop chains are tracked — canary in a field → appears in API request body → appears in a second response = two-hop propagation

### Phase 4 — Feedback and Prioritization

The feedback engine scores every state in the exploration queue using signals from both systems:

```
score = (new_edges_from_state × edge_weight)
      + (taint_hits_from_state × taint_weight)
      + (errors_triggered × crash_weight)
      - (times_visited × staleness_penalty)
```

States that produce new control flow coverage AND trigger taint hits get the highest scores. States that have been explored repeatedly without new findings get deprioritized. The queue is a min-heap ordered by inverse score — lowest-explored states surface first.

### Phase 5 — Crash and Anomaly Detection

Alongside both tracking systems, the crash detector monitors for:

- HTTP 5xx responses
- JavaScript exceptions and console errors
- Unexpected redirects
- Response time anomalies (blind injection signals)
- Stack traces in error bodies
- Unexpected authentication state changes

Any anomaly is recorded against the state and action that triggered it, and the state gets a score boost.

---

## What Gets Stored

Everything is persisted to SQLite via the corpus DB:

- **State graph** — nodes (state fingerprints) and edges (transitions)
- **Taint flows** — full canary-to-sink records with hop chains
- **Checkpoint stack** — browser state snapshots for backtracking
- **Anomaly log** — errors, crashes, and timing anomalies with triggering context
- **Action corpus** — the seed set and all mutations generated during exploration

Sessions can be paused and resumed. The graph accumulates across multiple runs against the same target.

---

## What It Produces

**State graph** — a visual map of every discovered application state and the transitions between them. Rendered as an interactive D3.js graph. Nodes are colored by coverage depth; edges flagged with taint hits or anomalies are highlighted.

**Taint report** — every canary that hit a sink, the full propagation chain, and the inferred vulnerability signal (XSS, IDOR, open redirect, SSRF, data leak).

**Anomaly report** — every error, crash, and timing anomaly with the exact state and action that triggered it.

**Raw corpus** — the full SQLite database, importable for follow-up manual testing.

---

## What It Is Not

- Not a vulnerability scanner. It produces signals and maps, not confirmed findings. Manual verification is required.
- Not a replacement for Burp Suite. It is a reconnaissance and fuzzing tool that feeds into manual testing.
- Not suitable for unauthenticated scanning of production systems. It is designed for authorized assessments only.
- Not a DAST tool in the traditional sense. It does not fire known vulnerability payloads — it explores behavior and surfaces anomalies.

---

## Tech Stack

- **Runtime**: Node.js
- **Browser automation**: Playwright
- **Persistence**: SQLite (via better-sqlite3)
- **Visualization**: D3.js (state graph), HTML/CSS (reports)
- **Deduplication**: Bloom filter (edge coverage set)
- **Scheduling**: Min-heap priority queue (exploration queue)
- **Hashing**: xxHash (fast state fingerprinting)

---

## Project Structure

```
project/
├── index.js                    // CLI entry point
├── core/
│   ├── seed-harvester.js       // Phase 1: Static analysis + seed corpus
│   ├── state-explorer.js       // Phase 2: DFS state graph exploration
│   ├── taint-tracker.js        // Phase 3: Canary injection + sink monitoring
│   ├── feedback-engine.js      // Phase 4: Scoring + queue management
│   ├── crash-detector.js       // Phase 5: Anomaly capture
│   └── worker-pool.js          // Parallel execution across targets
├── utils/
│   ├── canary-pool.js          // Canary generation, registry, TTL
│   ├── sink-scanner.js         // Scan responses/DOM/requests for canary hits
│   ├── state-hasher.js         // 4-tuple state fingerprinting
│   ├── bloom-filter.js         // O(1) edge deduplication
│   ├── action-scorer.js        // Priority calculation
│   └── corpus-db.js            // SQLite read/write layer
├── output/
│   ├── report-generator.js     // HTML + JSON exports
│   └── graph-visualizer.js     // D3.js interactive state graph
└── tests/
    ├── mock-spa/               // React test target
    ├── canary-pool.test.js
    ├── sink-scanner.test.js
    ├── state-hasher.test.js
    ├── taint-tracker.test.js
    ├── feedback-engine.test.js
    └── integration.test.js
