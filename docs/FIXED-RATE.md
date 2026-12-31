# Fixed-rate arrivals with a controlled pause

The `fixed-rate-demo NEW_DIRECTORY` command in source preview `v0.1.0-preview.3`
adds a deterministic FIFO experiment beside the existing wall-clock `run` and
`demo` commands. Existing CSV and summary JSON schemas apply to the wall-clock
commands. Use `fixed-rate.json` for the new command. Its schema is independent.
For earlier native packages, use the `v0.1.0-preview.2` download and that
release's provenance instructions.

## Experiment and result

The experiment uses integer virtual microseconds. Both scenarios admit all 101
requests at times 0, 1000, …, 100000 µs, independent of the completion sequence.
One FIFO worker takes 1000 µs per request. The controlled scenario finishes the
request already in service at 20000 µs, then starts no service until 40000 µs.
The common cutoff is 101000 µs. A completion at cutoff counts. A service start
at cutoff is outside observation.

- Queue time is service start minus arrival, since admission is immediate.
- Service time is completion minus service start.
- End-to-end time is completion minus arrival, including queue time.
- Each completed-only p99 uses rank `ceil(0.99 × n)` of the sorted observations.
  The baseline denominator is 101, with rank 100. The paused denominator is 81,
  with rank 81. The latter includes requests served after waiting through the pause.
- For the all-admitted end-to-end lower bound, each completed request contributes
  its full duration. Each censored request contributes its elapsed time from
  arrival to cutoff. Ranking these values with denominator 101 and rank 100 gives
  a lower bound on the corresponding full-completion p99, in this example
  21000 µs. It does not estimate the unknown durations beyond cutoff.

`baseline` and `controlledPause` each report offered, admitted, completed,
waiting and in-service counts, plus four p99 entries with `valueUs`, `samples`
and one-based `rank`. The `requests` list is in arrival order. Unobserved
timestamps and durations are JSON null. As in the original CLI, 64-bit time
values are decimal strings. Counts, ranks and configuration fields are JSON integers.
Run the command in two fresh directories to reproduce the same JSON bytes.

This source release models a single worker with fixed work and no rejection.
The wall-clock experiment covers bounded admission, generator misses and timestamp
collection under local scheduling. The virtual result makes no hardware,
network, production capacity or speed-improvement claim.
