BPF bytecode
============

Review the BPF program that bpfilter emits. Start with the :doc:`generation guide <../../generation>`, `generator <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/cgen/codegen.c>`__, and the affected hook and matcher. Use `RFC 9669 <https://www.rfc-editor.org/rfc/rfc9669.html>`__ for the ISA and `Linux verifier documentation <https://docs.kernel.org/bpf/verifier.html>`__ for kernel constraints. Check the project's :doc:`build requirements <../../build>` and identify which kernels and program types the change affects.

1. Trace the emitted instruction sequence, including stubs and fixups. Check instruction widths, immediates, branch targets, and helper arguments. Trace packet bounds, pointer types, register and stack initialization, and values that must survive a call along each changed path.
2. Track each value from packet or kernel storage through registers, map keys, and comparisons. State its width and byte order at each boundary. Check whether the conversion happens at generation time or in the BPF program.
3. Compare emitted instructions for the same hook and ruleset. Check whether added instructions are needed to preserve verdicts, side effects, or verifier acceptance. Report an actual load or verifier log when available and name the kernel it came from. Report instruction count and packet timing as separate measurements.

Suppose a generated matcher reads the packet length, calls a helper, then compares the length to a threshold. Check that the generated code preserves the length across the call. Verify the verdict for a packet on each side of the threshold.
