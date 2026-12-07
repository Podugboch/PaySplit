# Performance Test Report (Phase 8)

Date: 2026-12-07. Reproducible gated test:
`PAYSplit_LOAD_TEST=1 go test ./tests/ -run TestPhase8Load -v -count=1`
(3 runs executed; figures below are the final run, earlier runs agreed
within noise and are noted where material).

## Environment (measured, not assumed)

- Host: `leef-OptiPlex-7450-AIO`, Linux 6.17.0-14-generic x86_64
- CPU: Intel Core i5-6500 @ 3.20 GHz, **4 cores** (`GOMAXPROCS=4`)
- RAM: 7.5 GiB total (~1.7 GiB available during runs — shared dev box)
- Go: go1.26.0 linux/amd64
- Topology: in-process harness API (`httptest`) + isolated embedded
  PostgreSQL (separate server process) + fake providers on localhost.
  **No external provider/KYC endpoints were load-tested.**
- DB pool: `DBMaxConns=10` (harness config), PG pool stats read from
  the app's own pool (`h.app.DB.Pool.Stat()`, pgx v5).

## Scenarios and measured results (final run)

| Scenario | Workers × req | n | OK | Wall | Throughput | Median | P95 | P99 | Max |
|---|---|---|---|---|---|---|---|---|---|
| Concurrent login (`POST /v1/auth/login`) | 20×5 | 100 | 100 (200) | 10.20s | 9.8 rps | 2064 ms | 2521 ms | 2815 ms | 2917 ms |
| Wallet list (`GET /v1/wallets`) | 20×20 | 400 | 400 (200) | 456 ms | 876 rps | 18.3 ms | 40.0 ms | 61.5 ms | 76.8 ms |
| Beneficiary create | 10×4 | 40 | 40 (201) | 161 ms | 249 rps | 29.2 ms | 66.9 ms | 67.8 ms | 72.2 ms |
| Beneficiary list | 20×10 | 200 | 200 (200) | 215 ms | 930 rps | 17.1 ms | 39.7 ms | 53.2 ms | 57.9 ms |
| Duplicate beneficiary create (same account) | 20×1 | 20 | 1 (201), 19×409 | 84 ms | 237 rps | 57.9 ms | 83.5 ms | 83.5 ms | 84.1 ms |

Error rate: **0%** for login/wallet/beneficiary reads and distinct
creates. The duplicate-create row is a correctness probe: exactly
**1 of 20 accepted, 19 rejected with 409** — duplicate protection held
under concurrency.

## Resources (final run)

- **DB connections:** pool before = 2 total / 2 idle; after = **10/10**
  (pool fully grown to max), 0 constructing, 0 canceled acquires,
  **1755 empty acquires** (waits) — at 20-way concurrency against a
  10-connection pool, queuing is expected and contributes materially
  to the read latencies above. `AcquireCount` cumulative = 3144.
- **Memory:** process RSS before scenarios 165,264 kB; after
  (post-`runtime.GC()`) 2,004,056 kB high-water — Go retains freed
  arenas, so RSS does **not** imply a leak. Retained heap after GC =
  **3,650,168 bytes (~3.5 MiB)**, goroutines = 27. Pre-GC heap in the
  first (uncorrected) run measured ~1.5 GB of not-yet-collected
  garbage from the bcrypt-heavy login burst; after an explicit GC the
  live heap is small. **No leak evidence.**
- **CPU:** `RUSAGE_SELF` delta across scenarios = **28.5 CPU-seconds**
  over ~11 s wall (≈2.6 cores busy), dominated by bcrypt password
  verification during the login burst (embedded PG server CPU in its
  own process is not included in this figure).

## Interpretation (honest limits)

- **Login latency under burst is bcrypt-bound, not DB-bound:** median
  ~2.1 s at 20-way concurrency on 4 cores with 100 parallel password
  verifications queuing for CPU. Single-user login latency was not
  isolated in this gated test and is **not** claimed; earlier runs:
  median 1940–2065 ms, consistent.
- Read paths (wallet/beneficiary lists) sustain **~880–930 rps** with
  p95 ≈ 40 ms on this modest 4-core box, in-process + local PG.
  These are **local ceilings, not production benchmarks**: no network,
  TLS, external PG, or provider latency is included, and the box was
  shared (~1.7 GiB free).
- Worker throughput / queue delay were **not** re-benchmarked here;
  salary-processing concurrency is correctness-tested elsewhere
  (two-worker exactly-once, concurrent deposit/retry suites) rather
  than load-tested. No throughput number is invented for it.
- To reproduce: run the command above on comparable hardware; expect
  login-burst CPU saturation on ≤4 cores and pool queuing above 10
  concurrent DB-heavy requests at the default pool size.

## Recommendation

No performance defect requiring code change was found. Before any
real deployment: raise `DB_MAX_CONNS` to match instance CPU/PG limits,
consider bcrypt cost review if login floods are expected, and load-test
again against the actual hosting topology. These are deployment-tuning
notes, not Phase 8 blockers.
