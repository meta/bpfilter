Rule language
=============

Check how bpfilter reads, validates, and prints rules. Start with the :doc:`rule reference <../../../usage/reference/rules>`, the :doc:`matcher reference <../../../usage/reference/matchers>`, the `lexer <https://github.com/meta/bpfilter/blob/main/src/bfcli/lexer.l>`__, the `parser <https://github.com/meta/bpfilter/blob/main/src/bfcli/parser.y>`__, and the `matcher payload parsers <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/matcher.c>`__.

1. List the inputs the changed syntax accepts and the meaning of each one. Check that an invalid, empty, or oversized input returns an error with a clear message. Check that rule semantics are validated in ``libbpfilter``, so that direct library callers get the same checks as ``bfcli``.
2. Check that printed rules parse back to the same chain. Check that the reference pages, the ``--help`` text, and the `fuzzing dictionary <https://github.com/meta/bpfilter/blob/main/tests/fuzz/keywords.dict>`__ list the new syntax. Compare a new keyword with the nftables name for the same concept.
3. Choose valid, boundary, and invalid inputs for the `parsing tests <https://github.com/meta/bpfilter/tree/main/tests/e2e/parsing>`__. Include a print test for a new payload type. Name the input that separates the old behavior from the new one.

Suppose a new matcher accepts a pair of port bounds. Parse and print a rule, then parse the printed rule. Verify that both bounds and their order survive. Check that the CLI and the library API both reject reversed bounds.
