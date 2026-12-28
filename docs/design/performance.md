# Performance

## Requirements

The workload is a handful of visits per hour, so the targets aim for a kiosk that feels instant on a modest tablet and a service that stays small.

| Budget | Target |
| --- | --- |
| Kiosk first load, total transfer | Under 100 KB compressed, with a site's full list of 1,000 suggested names in the page |
| Kiosk screen-to-screen transition | Instant, with no network request between screens |
| Requests per load of the kiosk page | 4 or fewer, including the favicon |
| Server handler time, 99th percentile | Under 50 ms |
| Service memory at idle | Under 50 MB resident |
| Cold start to healthy | Under 2 seconds, however many visits the record holds |
| Release binary | Under 30 MB |

The first-load size and request count exclude files uploaded by an Administrator: the logo and the background are requested after the page renders, and the browser caches them permanently.

How to meet them (**must**):

- Static assets are embedded in the binary and served under `/static/{version}/` with `Cache-Control: public, max-age=31536000, immutable`. A new release busts the cache without a hashing step or build tooling. The stylesheet is the one asset an Administrator can change, and it is served the same way under `/look/{look}/`.
- HTML is served `no-store`.
- Caddy handles compression and HTTP/2; the Go service does neither. HTTP/3 is off by default: Chrome does not use it with a certificate from a private root, and enabling it would open UDP 443 for no benefit.
- The check enforces the handler time, the time of the store's own methods (`TestStoreTimeBudget`) and the binary size as absolute budgets, with no stored baselines.
- A search of the service log is outside the handler time, whether by text, by level or by date: it reads every line of the dates chosen, about a thousand in a millisecond. So is the Auditing page while lines wait for the collector, which it counts. The Service Log page, as it opens, reads the newest files only until it has the 500 lines that it lists; the check holds it to the handler time with a log in which nine lines of ten are refreshes.
- The check holds the query plan of every hot path (`TestHotPathPlans`): a plan that scans a table it should search, or sorts what an index already orders, fails it. The plans are the same on a fresh database and on one the Optimize task has analyzed.

How they are measured (not part of the check: the builder is shared, and the numbers need a person to read them):

- The store's benchmarks cover each workload: the kiosk's requests, the Dashboard and the visit lists, accounts and directories, the scheduler's minute, and the long reads (the export, Verify, a snapshot, a restore), on a fixture of a chosen number of visits.
- `BenchmarkExport` (internal/admin) measures the export over a real connection at 20, 5,000 and 100,000 visits: first and last byte, CPU, peak heap, and the return after a client leaves. `BenchmarkStaffPages` measures the staff pages that grow with their data (the Users page at 100 Hosts and 50 sites, a saved row, the Dashboard, Visits, Expected Guests, Updates), with their sizes.
- The contention suite (build tag `contention`, `TestContention`) runs the tablets beside the health route's write probe, spread and in a burst, and nine scenarios of tablets and staff against one store, from a single client to a stress load and the tablets beside each long staff task, and reports each kind of request's percentiles, the failures and timeouts, the waits of both connection pools, the peak heap and the size of the file and its log.
- `scripts/lab/bench` compares a base revision with the working tree: both run alternately, three times each, and `scripts/lab/benchcmp` reports the medians, their spread and a Mann-Whitney test. A change counts only when it is significant, which three runs can show only by every run of one side lying beyond every run of the other, and larger than 5%, about three times the largest difference measured between two runs of the same code.

## Decisions

### What the lab cannot show

- **The icon a real Chrome fetches, and the size of the page with zstd.** Headless Chromium fetches no icon, and no test compresses with zstd without a dependency. With gzip, the first load with 1,000 synthetic names is about 15 KB; real names compress less well.
