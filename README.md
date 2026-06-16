# web-explorer
Web Explorer, the AFL++-inspired fuzzer built for web targets.

# Structure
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
