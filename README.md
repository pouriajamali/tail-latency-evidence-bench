# Tail-Latency Evidence Bench

Maintained by [Pouria Jamali](https://github.com/pouriajamali) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

A small C#/.NET experiment that keeps the missing work visible. The generator follows a fixed open-loop schedule. A deliberately slow consumer fills a bounded channel; rejections and unfinished admissions remain in the result beside completed-only latency ranks.

Offline synthetic work only. No NIC, wire, exchange, cross-host latency, production HFT capacity or speed-improvement claim.

## Run the fixed-rate pause experiment

[v0.1.0-preview.3](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/tag/v0.1.0-preview.3) is the source preview for the deterministic experiment. Check the source ZIP against the release's `SHA256SUMS.txt`, extract it, open the extracted directory and run with .NET SDK 10.0.403:

```sh
dotnet restore src/Bench.Cli --locked-mode -p:DisableTransitiveFrameworkReferenceDownloads=true
dotnet run --project src/Bench.Cli -c Release --no-restore -- fixed-rate-demo artifacts/fixed-rate
```

Open `artifacts/fixed-rate/fixed-rate.json`. Exit 0 records the comparison. Exit 2 reports a usage or output error, including an existing output directory.

| Virtual-time scenario | Completed / admitted | Queue p99 (µs) | Service p99 (µs) | End-to-end p99 (µs) |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 101 / 101 | 0 | 1,000 | 1,000 |
| Worker pauses for 20 ms | 81 / 101 | 20,000 | 1,000 | 21,000 |

```mermaid
flowchart LR
  A[Arrival at 20 ms] -->|20 ms of queue wait| B[Worker resumes at 40 ms]
  B -->|1 ms of service| C[Completion at 41 ms]
```

Both scenarios offer one request every millisecond. At the 101 ms cutoff, 20 paused-run requests are still waiting. Completed requests contribute their full queue delay to end-to-end p99. The JSON reports exact sample counts and ranks, raw per-request timestamps and a separate all-admitted p99 lower bound that includes elapsed waits for censored requests. This is a virtual-clock queueing example. The existing wall-clock runner measures a separate local synthetic workload. See the [upgrade guide and JSON contract](docs/FIXED-RATE.md).

## Earlier native servicing preview

[v0.1.0-preview.2](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/tag/v0.1.0-preview.2) delivers .NET10 LTS SDK10.0.404/runtime10.0.15 with net10.0/C#14 and unchanged offline measurement/accounting semantics. Native Windows/Linux packages, source, SHA256 checksums and the known-key signature are published and actually download-verified. Windows unit tests: 15 total/0 failed; Linux: 15 total/0 failed. Native package checks and six new source/owner/byte rejection controls passed independently; M1 and benchmarks were not replayed.

Signed release source: [18e1d4a33e69](https://github.com/pouriajamali/tail-latency-evidence-bench/commit/18e1d4a33e694f20fbcb20781e69fbefb663d426). Native archive source commits: Windows `80f431f0bfde6032f97ac27b9fe56943cf3a52d4`, Linux `18e1d4a33e694f20fbcb20781e69fbefb663d426`. Product, build and package inputs match across the two commits. See the [servicing receipt](https://github.com/pouriajamali/tail-latency-evidence-bench/blob/d8334e1960a3e8ee583d728441b66f3c117148f4/docs/evidence/servicing-20261120/receipt.json) for native package details and limitations.

The original [v0.1.0-preview.1 and M1 evidence](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/tag/v0.1.0-preview.1) preserve the frozen oracle's known false positives. The oracle bundled with the earlier `v0.1.0-preview.2` native release has the same limitation. The independent M1 witness rejects those inputs. [Exact caller, source and fixture scope](https://github.com/pouriajamali/tail-latency-evidence-bench/blob/d2b42cb323717843d3e6facfe689fe87cd1654e4/docs/ORACLE-SCOPE.md).

This source revision fixes standalone preflight validation for N01–N08. The
oracle requires a valid declared configuration, actual exceedance of the
declared raw cap, zero cutoff and warmup, an empty offered-schedule digest,
header-only CSV and null statistics. The verdict describes consistency of
those files. M1's separate witness checks the recorded invocation as well.
Run the offline regressions with
`python -m unittest discover -s tools -p test_oracle.py`.

Download the [standalone oracle preview](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/tag/oracle-v0.1.0-preview.1)
to validate existing results or run the updated demo wrapper with the signed
preview.2 native executable. The Python ZIP is a separate distribution and
does not require an SDK. The preview.2 native archives retain their original
bundled Python tools.

## Architecture review

Read the [architecture case study](docs/ARCHITECTURE-CASE-STUDY.md) for the decision, rejected alternatives, failure examples, frozen-release evidence and short English/Persian introductions. Follow the [30-minute four-project review](https://github.com/pouriajamali/trading-execution-lab/blob/main/docs/FLAGSHIP-REVIEW.md) for a guided discussion. The [evidence index](docs/FLAGSHIP-EVIDENCE.json) separates runtime/tag CI from later documentation commits.

## Start with the decisions and their proofs

| Decision | Evidence |
| --- | --- |
| Do not hide overload by blocking the generator | Same nominal schedule/seed for healthy and slow cases; actual admissions/rejections recorded |
| Do not treat missing work as fast work | Generator misses, rejections and cutoff-censored admissions are separate counts |
| Do not invent a tail from a small sample | Exact raw-sample ranks; p99.9 suppressed below 100,000 completions |
| Do not silently lose measurement records | A requested run beyond the record cap returns INCOMPLETE before starting, without quantiles |
| Do not trust the producer's own statistics | Independent Python integer/Fraction oracle with regressions for complete runs and record-cap preflight |

## Run the earlier native preview

Published preview: [`v0.1.0-preview.2`](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/tag/v0.1.0-preview.2). Download **[Windows x64](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/download/v0.1.0-preview.2/tail-latency-evidence-bench-v0.1.0-preview.2-win-x64.zip)**, **[Linux x64](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/download/v0.1.0-preview.2/tail-latency-evidence-bench-v0.1.0-preview.2-linux-x64.tar.gz)** or [source](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/download/v0.1.0-preview.2/tail-latency-evidence-bench-v0.1.0-preview.2-source.zip). Get the [checksums](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/download/v0.1.0-preview.2/SHA256SUMS.txt), [checksum signature](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/download/v0.1.0-preview.2/SHA256SUMS.txt.sig) and [public key](https://github.com/pouriajamali/tail-latency-evidence-bench/releases/download/v0.1.0-preview.2/SIGNING-PUBLIC-KEY.pub); verify downloaded bytes with [PROVENANCE.md](PROVENANCE.md) before executing them. Local builds and CI artifacts are separate from published releases.

From the extracted Windows x64 package:

```powershell
.\tail-evidence.exe --help
python tools/native_demo.py --cli tail-evidence.exe --out artifacts/demo
if ($LASTEXITCODE -ne 0) { throw 'Evidence validation failed' }
Get-Content artifacts/demo/receipt.json
Get-Content artifacts/demo/oracle.json
```

From the extracted native Linux x64 package:

```sh
./tail-evidence --help &&
python3 tools/native_demo.py --cli ./tail-evidence --out artifacts/demo &&
cat artifacts/demo/receipt.json
```

The self-contained CLI needs no SDK or online service. Python 3.12+ runs the independent verifier; OpenSSH verifies package provenance. Windows and Linux run their native CLI. Existing WSL can run the Linux package; its measurements are VM observations, never bare-metal or cross-platform speed evidence.

The demo runs three healthy/slow pairs, 5,000 planned requests each, a 100 microsecond period, channel capacity 64 and a fixed 20 millisecond drain. All cases use the same offered schedule, seed, cutoff/deadline settings and executable. The service loop's configured busy-wait target changes from 10 to 500 microseconds per work unit; this is a controlled overload fixture, not an optimized application. Sample values vary with OS load, scheduling, virtualization, clock and JIT. CI checks arithmetic/chronology/caps, without performance pass thresholds.

Use a new output directory for every attempt. Raw CSV, summary JSON and independent receipts are retained. COMPLETE means complete accounting; it does not mean every request was attempted, admitted or successful.

## Read the result before the percentile

```text
planned  = generatorMissed + attempted
attempted = admitted + rejected
admitted = completedAtCutoff + censoredAtCutoff
completedAtCutoff = success + failure
```

Generator lateness and deadline flags are orthogonal to those partitions. A completed synthetic failure still has a completion timestamp. Censored work has no observed completion by the fixed cutoff. An unvisited planned arrival at cutoff is a generator miss; no actual-send timestamp is invented.

Ranks use completed records only and keep their denominator beside them. Missing work can bias those ranks. p99.9's 100,000-completion display floor is a policy, not a confidence guarantee. See [measurement contract](docs/CONTRACT.md) and [observations and limitations](docs/OBSERVATIONS.md).

## Build and separate diagnostics

The signed servicing tag requires exact .NET SDK 10.0.404, runtime 10.0.15 and C#14. Check out that tag before building:

```sh
git fetch origin tag v0.1.0-preview.2
git switch --detach v0.1.0-preview.2
dotnet restore TailLatencyEvidence.slnx --locked-mode
dotnet build TailLatencyEvidence.slnx -c Release --no-restore -m:1
dotnet run --project tests/Evidence.Tests -c Release --no-build -- -result-xml artifacts/unit.xml
```

The runtime CLI uses BCL only. BenchmarkDotNet 0.15.8, xUnit v3 4.0.3 and dotnet-trace 10.0.750501 are pinned development/test tools, excluded from the shipped runtime graph. To repeat the isolated observer benchmark, run from `benchmarks/ObserverBench` and supply a NEW artifacts directory:

```sh
dotnet run -c Release -- ../../artifacts/observer
```

Its job explicitly uses `DontEnforcePowerPlan`. A successful process with zero executed benchmarks is rejected. This measures clock/read-and-store primitives separately; it is not the whole harness's observer cost and is not subtracted from end-to-end timings.

```mermaid
flowchart LR
  G[Fixed nominal schedule] --> A[Nonblocking admission]
  A --> Q[Bounded Channel]
  A --> R[Raw records including misses and rejects]
  Q --> C[Single consumer]
  C --> R
  R --> O[Independent offline oracle]
  O --> S[Counts and completed-only ranks]
```

Optional developer tracing also requires the SDK: restore the local tool manifest, then collect only an explicitly launched lab child. Keep trace-on data separate from trace-off data:

```sh
dotnet tool restore
dotnet tool run dotnet-trace collect --buffersize 32 --profile dotnet-sampled-thread-time,dotnet-common --duration 00:00:05 --output artifacts/owned.nettrace -- ./tail-evidence run healthy artifacts/traced
```

Use the appropriate CLI path from the source/package working directory; do not attach the tool to unrelated processes. Traces stay private by default. A captured trace does not prove causality or a latency improvement.

See [decisions](docs/ADR.md), [runbook/review](docs/RUNBOOK.md), [notices](NOTICE.md) and [provenance](PROVENANCE.md). The original code is [MIT licensed](LICENSE). Open an [issue](https://github.com/pouriajamali/tail-latency-evidence-bench/issues) for feedback or a bug report.

[CI resource policy](docs/CI-POLICY.md): the workflow definition separates documentation checks from native validation. GitHub Actions is disabled. Published runtime tags and release assets remain unchanged.
