Packet-path performance
=======================

Identify whether a change slows packet filtering and where the cost is paid. Start with the :doc:`benchmarks guide <../../tests>` and the `benchmark suite <https://github.com/meta/bpfilter/tree/main/tests/benchmarks>`__.

1. Identify work done per packet, per rule, and during chain generation or loading. Select a workload that reaches the changed path. Include the ordinary case when a change serves an edge case. Keep rule semantics and verdicts comparable across the two revisions.
2. Use a host configured for repeatable benchmarks. Keep CPU placement and frequency settings consistent and avoid competing workloads. Compare base and head on that host with the same kernel, hook, ruleset, and packet mix. Repeat runs and report the variation. Treat a timing difference as inconclusive if run-to-run variation could account for it. Report kernel-measured BPF execution time for the packet path. Report generated instruction count, verifier work, and chain loading time separately when relevant.
3. Use the existing benchmark or ``bfbencher`` when it can answer the question. If a comparable run is unavailable, state the mechanism that could change cost and the workload needed to measure it. Leave performance acceptance and tradeoffs to the maintainer.

Suppose a change adds a map lookup to a matcher. Compare base and head with packets that reach the matcher and with packets that take an earlier verdict. Report BPF execution time for each mix. If the change also creates a map, measure chain loading separately.
