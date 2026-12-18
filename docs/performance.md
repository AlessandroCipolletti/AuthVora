# Performance

These are single-process timings of the SDK methods a host calls. They are not an HTTP load test, and they are not a latency guarantee. See [stability](stability.md).

`pnpm bench` builds the package and times `users.signup`, `users.login` for a known user, `users.login` for an unknown email, `sessions.refresh`, and `sessions.verifyAccess`. The run uses `mode: 'production'`, bcrypt cost 12, an in-memory SQLite database, and `autoMigrate: true`. It removes `AUTHVORA_*` from the environment for the run and restores those values afterwards, so a host shell cannot change the bcrypt cost, turn on a second factor, or fail production startup. Login for an unknown email still runs a bcrypt compare. The published table is bcrypt, not Argon2id. The command prints Node, the CPU, the SQLite driver, and the table below. It fails when a scenario throws, a sample is not finite, or the resolved config is not the production password setup. It does not fail when a machine is slow. The monthly GitHub Actions job runs it and uploads the log. Pull-request CI does not.

Percentiles are nearest-rank: sort the samples and take the value at `ceil(ratio * count) - 1`. `ops/sec` is the sample count divided by the total time. The parallel row is three batches of four concurrent `users.login` calls. Its percentiles are the wall time of one batch, and its `ops/sec` counts completed logins.

bcryptjs runs the compare on the JavaScript thread. One process therefore finishes about one login per compare. That is about one compare per core when the host runs one process on that core. Four concurrent logins in the same process did not raise throughput. `verifyAccess` is the figure that matters on each authenticated request.

## Local run

Measured on 18 December 2026.

- Node v26.13.1
- Apple M5 Max, 18 cores
- SQLite driver `better-sqlite3`
- bcrypt cost 12
- `sqlite::memory:`, production mode

| scenario | n | p50 ms | p95 ms | p99 ms | ops/sec |
| --- | ---: | ---: | ---: | ---: | ---: |
| signup | 20 | 307.17 | 314.04 | 335.27 | 3.24 |
| login hit | 40 | 308.48 | 314.50 | 316.94 | 3.24 |
| login miss | 40 | 307.96 | 308.46 | 616.33 | 3.18 |
| refresh | 40 | 0.10 | 0.15 | 0.36 | 8339 |
| verifyAccess | 200 | 0.05 | 0.07 | 0.16 | 17512 |
| login parallel x4 | 3 | 1231.91 | 1233.12 | 1233.12 | 3.27 |

One unknown-email login in that run took about two compares, so login-miss p99 is higher than p95. The median matches a known-user login.

Signup and login are dominated by bcrypt cost 12. A lower cost is rejected outside test mode. The stats helper is covered by `packages/authvora/test/bench-stats.test.ts`, which does not run this loop. The runner is `packages/authvora/bench/hot-paths.ts`.
