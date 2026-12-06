API contracts
=============

Explain what changes for callers and check that the new behavior matches the documented contract. Start with the `public API <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/include/bpfilter/bpfilter.h>`__, :doc:`CLI reference <../../../usage/reference/bfcli>`, and :doc:`chain lifecycle <../../../usage/explanation/lifecycle>`. See the `C and C++ integration tests <https://github.com/meta/bpfilter/tree/main/tests/integration>`__ for examples of caller checks.

1. Identify the affected interface or data. Compare behavior for a concrete C or C++ caller, CLI command, or saved state. Check signatures, layout, symbols, and observable results where relevant.
2. Check the new contract for ownership, return values, defaults, and state on failure. Trace a representative caller or saved state and check whether existing tests cover the outcome.
3. Explain the impact and possible migration when callers need to change. For a compatibility finding, cite a documented promise or accepted decision that applies to the affected version. The maintainer decides whether a break is justified.

Suppose a patch adds JSON output and changes the default text layout. Run an existing command without the new option and compare its output with the documented default. Check whether a caller that parses the old layout can still request it during migration.
