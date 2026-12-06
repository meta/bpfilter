Input validation
================

Follow each value that enters bpfilter from outside, and check what the code does when the value is wrong. Start with the `public API <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/include/bpfilter/bpfilter.h>`__, the `serialization API <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/include/bpfilter/pack.h>`__, the `state persistence <https://github.com/meta/bpfilter/blob/main/src/libbpfilter/state.c>`__, and the parameter validation rules in the :doc:`style guide <../../style>`.

1. List the values the change reads from rule text, command-line options, public API arguments, serialized data, and pinned state. State the type, the valid range, and the size of each one.
2. Check each conversion and bound. Numeric parsing must reject trailing characters and overflow. Check an enumeration value against its sentinel and flags against a mask of the defined bits. Check a length before a copy, and a size that differs between 32-bit and 64-bit builds. Check that each serialized field is read under the key it was written with, and that an absent field has a defined value.
3. State what the caller receives for each invalid input: a negative errno value, and an object left unchanged. Choose an out-of-range, a truncated, and an oversized input for the test.

Suppose a loader reads a 64-bit rule count from saved state and stores it in an unsigned 32-bit field. Try a count of ``4294967296``. Verify that the loader rejects the count before narrowing it or changing the installed chain.
