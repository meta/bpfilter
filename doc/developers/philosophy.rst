Development philosophy
======================

Make intent clear in the code
-----------------------------

Give every module, file, function, and type a clear purpose. Group files in a module by responsibility. For example, ``src/libbpfilter/cgen`` contains the bytecode generator, and ``src/libbpfilter/bpf`` contains the sources for the ELF stubs. Keep each file focused on definitions that serve one purpose. ``src/libbpfilter/chain.c`` implements operations on ``struct bf_chain``, including construction, validation, and cleanup.

Put shared rule semantics and validation in ``libbpfilter``. Keep ``bfcli`` focused on parsing CLI input and presenting library operations. Keep hook-specific behavior explicit. See the :doc:`library overview <modules/libbpfilter/libbpfilter>`.

Use the definition of a symbol as the primary way to express its purpose. A function's name, parameters, and return type should help callers understand what it does, what they pass in, and what they get back. For example, ``bf_chain_new()`` names the operation. The function allocates a chain and stores its address in ``*chain`` through the ``struct bf_chain **chain`` parameter. Its ``int`` return value carries ``0`` on success or a negative errno value on failure. Document details such as ownership transfers and error behavior in the API contract.

Give each documented claim one authoritative source. Keep that source close to what it describes. For example, document a function's ownership contract beside its declaration. Link to the contract from guides that use the function.

Make ownership and state explicit
---------------------------------

Make it possible to identify who owns each resource and who must release it. Show where ownership transfers and which outcomes trigger the transfer. For example, ``bf_hashset_add(set, &data)`` transfers ownership of the element pointed to by ``data`` to the hash set on success. On ``-EEXIST``, the caller still owns the element. See :doc:`memory` for the conventions that make these transfers visible in code.

Keep objects consistent after every operation, including when it returns an error. Give callers access to an object once it is ready to use. For example, ``bf_chain_new()`` validates the rules before publishing the new chain through its output parameter. If validation fails, it returns ownership of the supplied sets and rules to the caller.

Keep derived state in sync within the operation that changes its inputs. For example, a set update revalidates the chain so a rule can become active again when its set is refilled.

An invariant is a condition that must hold whenever callers can observe an object. Document each invariant beside the type or API that owns it. Check it at runtime where an input or state change can violate it. For example, ``bf_chain_new()`` uses a guard clause to reject an unknown hook before it allocates a chain. See :doc:`style` for validation conventions.

Make interfaces easy to use correctly
-------------------------------------

Design interfaces so callers can see how to use them and tools can catch misuse. Use compiler checks or other deterministic checks where possible. For example, ``bf_chain_dump()`` takes a ``const struct bf_chain *``. The parameter expresses read-only access, and the compiler diagnoses assignments to chain fields through that pointer.

Follow established conventions across the codebase so callers can apply what they already know. Depart from a convention when the benefit is substantial. Consider whether the change calls for a wider refactor. For example, when a new output-parameter convention would prevent recurring misuse, consider updating the related constructors together.

Prefer idempotent operations when callers may repeat them, such as cleanup or setting a desired state. Repeating an idempotent operation has the same intended effect as calling it once. Document what happens on repeat calls and whether callers can retry after an error. For example, ``bf_chain_free(&chain)`` clears ``chain``. A second call is safe because ``chain`` is now ``NULL``.

Preserve the behavior callers rely on across updates, replacements, and failures. Consider verdicts, counters, log readers, and pinned state. For example, a set update should keep an open log reader working. If an update can fail partway through, document what remains installed and what happens on retry. See the :doc:`chain lifecycle <../usage/explanation/lifecycle>`.

Keep deprecated interfaces working and tested until removal. Document deliberate behavior changes and explain how callers can migrate when existing uses break.

Prefer removing code to adding it
---------------------------------

First look for code you can remove while preserving functionality. When a feature or fix requires new code, make the smallest change that keeps the code clear and follows these principles. Reuse existing code when its contract fits, and improve it where needed. For example, when two paths need the same validation, have both call the existing validator and remove the duplicate.

Keep distinct contracts separate when sharing would make them harder to understand. Check the condition the code depends on directly. For example, check for the specific BPF fixup type the caller needs. The total number of fixups can change independently of that type.

Measure the cost you change
---------------------------

Keep work specific to exceptional cases out of the common path. Compare performance before and after the change on a workload that reaches the affected path. Report chain loading time, packet execution time, and verifier work separately when relevant. For example, when removing a chain copy, benchmark loading chains with large sets and measure packet execution separately. See the :doc:`test and benchmark guide <tests>`.

Keep changes atomic and verifiable
----------------------------------

Make each commit self-contained. Give it one purpose and include everything needed for that change. For example, add a matcher, its tests, and its user documentation in the same commit. Defer unrelated fixes to separate changes, even when they are small.

Review your own diff and explain why the change is needed in the commit message. Fold review fixes into the commits they correct. Use the pull request to explain who is affected, describe tradeoffs, and report verification. See the :doc:`style guide <style>` and the :doc:`contribution requirements <contributing>`.

Make it possible to verify why a change is correct. Explain the behavior it affects and use the shared harness to verify the observable result through the relevant interface. A regression test should fail before the fix and pass after it. For example, to verify that refilling an empty set reactivates a rule, check a matching packet's verdict before and after refilling the set.

Exercise the relevant hooks and kernel paths when a userspace test cannot establish the result. For example, test IPv4 traffic through a real dual-stack IPv6 socket at a ``cgroup_skb`` hook. ``BPF_PROG_TEST_RUN`` derives the socket family from the packet protocol and cannot reproduce that combination. See the :doc:`test guide <tests>`.

Start with the property a test should verify across inputs. Choose cases that could expose a violation of the expected behavior. Name the distinct failure each additional test is meant to catch.
