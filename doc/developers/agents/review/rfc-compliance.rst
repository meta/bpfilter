RFC compliance
==============

Determine whether the protocol behavior fits the specification and bpfilter's documented scope. Start with :doc:`packet processing <../../packets_processing>`, :doc:`matcher semantics <../../../usage/reference/matchers>`, and :doc:`hook capabilities <../../../usage/reference/hooks>`.

1. Find the governing RFC and the precise section in the `RFC Editor <https://www.rfc-editor.org/>`__. Check applicable updates, obsoletions, and verified errata. For an assigned protocol number or field value, check the relevant `IANA registry <https://www.iana.org/protocols>`__.
2. Identify which requirements apply to a packet filter at the affected hook. Explain which bytes or kernel metadata are available there. Distinguish wire layout from the expected handling of unsupported or unreadable data.
3. Compare field widths, byte order, header lengths, and protocol transitions with the implementation. Choose relevant valid, boundary, or incomplete inputs. State the expected verdict or matcher result under the documented rule semantics.
4. When parsing is incomplete or a protocol case is unsupported, trace the matcher result through later rules and the default verdict. Flag any path that allows traffic the documented rules or chain policy require the filter to block. Raise ambiguous policy choices for the maintainer.

Suppose a patch reads the first port field of a TCP header to evaluate a destination-port rule. Use a packet with distinct source and destination ports. Verify that the verdict follows the destination port. See the `TCP header format <https://www.rfc-editor.org/rfc/rfc9293.html#section-3.1>`__.
