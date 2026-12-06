Test evidence
=============

Check that the tests in a change prove the behavior the change claims. Start with the :doc:`test guide <../../tests>`, the `test harness <https://github.com/meta/bpfilter/tree/main/tests/harness>`__, and the `end-to-end helpers <https://github.com/meta/bpfilter/blob/main/tests/e2e/e2e_test_util.sh>`__.

1. List each test the change adds or modifies and the failure it is meant to catch. Decide whether the test fails on the base revision. Run it on base when a build is available, and trace the code otherwise. Name a wrong implementation that would still pass.
2. Check that the test runs at the layer that can reproduce the behavior and that the build registers it. Check that it uses the harness and asserts observable results such as verdicts and counter values. Flag a test that depends on timing, on state left by another test, or on the internals of the function it tests.
3. When a change edits an existing test to make it pass, check whether the edit hides a behavior that users can reach. Report a behavior change that arrives without a test, and name the smallest test that would cover it.
4. Review changed-line and function coverage when the caller or CI supplies a report for the reviewed revision. Name uncovered behavior that merits a test. State when coverage data is unavailable, including when CI supplies only check results.

Suppose a patch makes a rule counter increment only on matches. A test with one matching packet would also pass if the counter increments for every packet. Send a matching and a nonmatching packet. Check that the counter rises by one after the match and stays at that value after the miss.
