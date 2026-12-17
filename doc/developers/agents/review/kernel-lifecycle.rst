Kernel lifecycle
================

Trace what an operator sees when bpfilter loads, attaches, updates, or removes a chain. Start with the :doc:`chain lifecycle <../../../usage/explanation/lifecycle>`, `locking invariants <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/core/lock.h>`__, `API operations <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/api.c>`__, and `persistence implementation <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/state.c>`__.

1. Identify the installed program, links, maps, and pins before the operation. Trace preparation, publication, and cleanup. State which locks or kernel operations protect each transition, and which state readers can observe.
2. Follow relevant failures before and after the first visible change. Check what remains attached or pinned, whether restoration can fail, and what a retry or concurrent update sees. Use the operation's documented recovery contract and check for differences across affected hooks.
3. Choose a test that would catch the distinct failure. Verify what still filters after the failure and whether the next operation succeeds where the API promises it can. Check retained counters or log readers where they are part of the operation's contract. See the `chain update tests <https://github.com/meta/bpfilter/blob/main/tests/e2e/cli/chain_update.sh>`__.

Suppose a Netfilter update detaches the old links and then fails while pinning the new ones. Check which program still filters and which pins remain. Check whether a retry succeeds if the recovery contract promises it can.
