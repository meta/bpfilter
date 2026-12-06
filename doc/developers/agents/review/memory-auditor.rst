Memory ownership
================

Trace ownership of C objects, file descriptors, and locks through normal and error paths. Use the :doc:`memory guide <../../memory>` for cleanup and transfer conventions. Use each function's Doxygen contract to assess its callers. Report contract drift separately to the parent reviewer.

1. Trace acquisition, initialization, transfer, container insertion, and teardown for changed resources. Check cleanup attributes, output parameters, descriptor sentinels, and lock scope against the documented conventions. Check acquisition failure and partial cleanup along each changed path.
2. When available, use focused tests or the memory guide's sanitizer build to confirm a suspected failure. Locate the ownership transition and who frees the resource on that path. Report the scope audited and checks performed.

For example, a constructor that returns an error leaves ``*out`` unchanged. A failure test can give ``*out`` a valid prior value and check that it survives. See the `output-parameter contract <../../memory.html#output-parameter-contract>`__.
