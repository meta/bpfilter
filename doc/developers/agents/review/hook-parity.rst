Hook parity
===========

Check a change against every hook type that can run it, including the hooks the change does not touch. Start with the :doc:`hook reference <../../../usage/reference/hooks>`, the :doc:`hook explanation <../../../usage/explanation/hooks>`, the hook backends in the `generator directory <https://github.com/meta/bpfilter/tree/main/src/libbpfilter/cgen>`__, and the matcher metadata in `matcher.c <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/matcher.c>`__.

1. List the hook types that reach the changed matcher, verdict, log field, or shared stub. For each one, state what the program context provides: the headers present, the source of the L3 and L4 protocols, and the helpers the program type may call.
2. Check that chain validation rejects each unsupported combination before code generation. Check ``unsupported_hooks`` in the matcher metadata and the hook notes in the :doc:`matcher reference <../../../usage/reference/matchers>`.
3. Check that a test covers each hook type whose context differs. Name the input that would fail on that hook.

Suppose a shared matcher reads an Ethernet header to find the start of the IP header. Test it on an Ethernet hook and on a hook whose context starts at the IP header. Check that each hook supplies the correct offset or rejects the rule during validation.
