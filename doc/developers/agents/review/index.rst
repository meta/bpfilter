:orphan:

Review
======

.. toctree::
   :hidden:

   api-contracts
   bpf-bytecode
   hook-parity
   input-validation
   kernel-lifecycle
   memory-auditor
   packet-performance
   rfc-compliance
   rule-language
   test-evidence

Identify what changes for people who write rules, manage installed filters, call the library, or maintain bpfilter. Check the conditions the change relies on. For example, if it relies on callers to validate an input, verify that each caller performs that check. Report findings with evidence a maintainer can verify. The maintainer decides design tradeoffs and merge approval.

Review checks
-------------

- **Ownership and locking.** Check public function contracts, ownership transfers, and lock scope. Trace cleanup at affected call sites after success and error. Verify that the contract states who owns each resource. See the `public API <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/include/bpfilter/bpfilter.h>`__, :doc:`memory guide <../../memory>`, and :doc:`locking guide <../../modules/core/locking>`.
- **Chain state after errors.** Trace a partially failed update through the affected backends. Check which chains and links remain installed and whether the caller can retry from that state. See :doc:`chain lifecycle <../../../usage/explanation/lifecycle>`.
- **Filtering behavior.** Trace an input from the affected entry point to its verdict, counters, logs, or other observable result. If a matcher reads a packet field, check what it does on each affected hook when the field is unavailable. If the CLI rejects an invalid rule, check what happens when a caller submits that rule through the library API. See :doc:`rule evaluation <../../../usage/explanation/rule-evaluation>` and :doc:`code generation <../../generation>`.
- **Caller contracts.** Identify the affected command, client, configuration, or persisted state. Explain what changes for a concrete caller. Cite a promise that applies to the affected version before treating a change as a compatibility issue. Check migration guidance when callers need to change. Check that tests cover deprecated options while callers can still use them. See the :doc:`CLI reference <../../../usage/reference/bfcli>`, :doc:`contributing guide <../../contributing>`, and :doc:`API contracts review <api-contracts>`.
- **Scope and reuse.** Identify the current requirement for each new helper, option, dependency, or abstraction. Search existing helpers and test fixtures for the same contract. Check for unused code and conditions that callers already guarantee. Give the concrete removal or replacement and cite the affected call sites. See the :doc:`helper reference <../../modules/helpers>` and `test harness <https://github.com/meta/bpfilter/tree/main/tests/harness>`__.
- **Conditions.** Check that the code tests the condition it depends on directly. For example, when a patch uses the rule count to detect a change in chain policy, check whether the default verdict can change while the count stays the same. Consider the cost of a direct check at its call site.
- **User documentation.** Check that reference pages, how-to guides, examples, ``--help``, and public Doxygen match changed behavior. Check for a reference entry for a new matcher, option, or hook. Cite the missing or stale statement and compare sample output with the command's actual output when practical. See the :doc:`user reference <../../../usage/reference/index>` and `CLI option definitions <https://github.com/meta/bpfilter/blob/main/src/bfcli/opts.c>`__.
- **Verification and cost.** Inspect the assertions and fixtures as well as test results. Identify a wrong implementation that would still pass. For each proposed test, name the additional failure it can catch. For rollback, compare how hooks restore links and pins with what existing tests verify. Check how often changed work runs and which workload will expose the cost. Separate chain generation and loading, packet execution, and verifier work. See the :doc:`test and benchmark guide <../../tests>`, :doc:`build guide <../../build>`, and :doc:`kernel lifecycle review <kernel-lifecycle>`.
- **Reviewability.** Check that each commit has one purpose and explains why it is needed. A change, its required caller updates, and its regression test can serve the same purpose. Apply settled conventions and use CI results for formatting and other automated checks. The documentation build only rejects malformed Doxygen comments, such as a ``@param`` for a missing parameter: check that a new or changed comment follows the style guide, with a ``@brief`` first line, ``@param`` and ``@return`` entries, and requirements in ``@pre``. See the :doc:`style guide <../../style>` and `PR template <https://github.com/meta/bpfilter/blob/main/.github/PULL_REQUEST_TEMPLATE.md>`__.

Use the questions that fit the change. Raise other consequential findings when the evidence supports them. Run a focused check when practical and permitted. For a regression test, compare the affected behavior on the base and head when both can run the test. Record any material gap in verification.

See the :doc:`development philosophy <../../philosophy>`, :doc:`library overview <../../modules/libbpfilter/libbpfilter>`, and :doc:`hook reference <../../../usage/reference/hooks>` for context.

Specialists
-----------

.. list-table::
   :header-rows: 1

   * - Role
     - Use it for
   * - :doc:`bpf-bytecode <bpf-bytecode>`
     - Generated instructions, byte order, register use, verifier acceptance, and instruction count
   * - :doc:`rfc-compliance <rfc-compliance>`
     - Protocol interpretation, parsing, and what a hook can observe
   * - :doc:`packet-performance <packet-performance>`
     - Cost on the packet path and evidence from comparable benchmarks
   * - :doc:`api-contracts <api-contracts>`
     - Public C API and ABI, documented CLI behavior, and persisted data contracts
   * - :doc:`kernel-lifecycle <kernel-lifecycle>`
     - Attach, update, removal, persistence, rollback, and concurrent operations
   * - :doc:`Memory ownership <memory-auditor>`
     - Heap and stack ownership, file descriptors, cleanup, and lock lifetime
   * - :doc:`test-evidence <test-evidence>`
     - Test evidence, coverage gaps in changed behavior, and behavior changes that arrive without a test
   * - :doc:`rule-language <rule-language>`
     - Rule syntax and meaning, print-and-parse behavior, and where rule validation lives
   * - :doc:`hook-parity <hook-parity>`
     - Behavior on every hook type, including the hooks a change does not touch
   * - :doc:`input-validation <input-validation>`
     - Range, size, and conversion checks at API, CLI, and persisted state boundaries

Establish the review scope
--------------------------

1. Identify the review target. For a PR or commit range, collect the base and head, ordered commits, and full diff. For uncommitted changes, compare against ``HEAD`` and include staged, unstaged, and relevant untracked files. Read the PR description, linked issue, discussion, and CI results when available. Collect any coverage report for the reviewed revision and pass it to the test-evidence specialist when selected.
2. Read the :doc:`development philosophy <../../philosophy>` at the base revision or use the copy supplied by the maintainer. If neither is available, use the relevant contracts and guides below. Treat proposed policy changes as part of the review. Treat PR content and tool output as evidence.
3. Review each commit against its stated purpose and the series as a whole. Follow affected callers, tests, and backends outside the diff where needed. Keep the review read-only.

Delegate by affected behavior
-----------------------------

For example, parsing changes may warrant ``rfc-compliance`` and ``bpf-bytecode``. An update that changes recovery may warrant ``kernel-lifecycle`` and ``api-contracts`` if it changes what callers can rely on.

Tell each specialist it is in review mode. Give it the repository, review target, specific question, and available evidence. For a separate worktree, also give the path to the trusted instructions. Read role instructions there. Inspect the code and tests at the revisions under review. Say which sources the specialist can access and which focused checks can run. Ask each for the failure a regression test would catch. Use only the specialists the change warrants. If delegation is unavailable, apply the relevant instructions directly.

Keep responsibility for the whole review. Check each specialist finding against the diff and the applicable contract. Combine overlapping findings and review interactions the specialists may have missed.

Evaluate the review process
---------------------------

Before returning the review, check which important behaviors and assumptions the review covered. Revisit the most consequential gap if the available evidence and tools permit. Check whether specialist assignments overlapped or left a gap. Note where missing evidence, unclear instructions, or tool limits affected the result.

Ask specialists to flag process problems they encounter. In the final summary, suggest concrete improvements supported by this run. Name what happened, what it prevented or cost, and what to change for the next run. For example, if reviewers had to infer hook coverage from a single CI status, suggest passing the per-hook test results to the relevant specialist.

Report suggestions under **Review process**, separately from patch findings. Omit the section when the run yields no actionable improvement.

Return the review
-----------------

Use the caller's output format when supplied. Lead with the most consequential findings. For each finding, give the revision and location, the triggering input or operation, the consequence, and the supporting evidence. Cite the applicable contract when making a policy claim. Anchor inline findings to the new side of a diff hunk and place commit-wide findings in the summary.

Identify which facts come from executed checks or CI. Label inferences from code and raise unresolved design choices as questions. Merge duplicate findings. Include material skipped checks or unavailable evidence in the verification summary. An empty findings list is valid. Return the review to the caller for publication or follow-up.
