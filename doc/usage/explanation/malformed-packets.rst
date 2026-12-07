Malformed packets
=================

XDP and TC ingress see packets before Linux validates their IP headers.
bpfilter checks header lengths and selected header fields before evaluating
rules. A parser drop increments the chain's ``error`` counter, even when the
chain contains no header matchers. See :doc:`../how-to/inspect`.

Drops before rule evaluation
----------------------------

On packet hooks, bpfilter drops an IP packet if it cannot read the fixed IP
header. The fixed header is 20 bytes for IPv4 and 40 bytes for IPv6. It also
drops packets when a transport header it parses extends beyond the declared
IP length or the packet buffer. It reads at least 20 bytes for TCP and 8 bytes
for UDP, ICMP, and ICMPv6. This check also applies to the first fragment.

For IPv4, the Internet Header Length (IHL) must be at least five 32-bit words.
The header length indicated by IHL must fit in Total Length. When Total
Length is zero, skb hooks and generic XDP can use packet bounds for
unfragmented offload buffers that exceed 65,535 bytes at the IP layer. TC and
cgroup skb also check GSO metadata. Driver-mode XDP drops IPv4 packets with
zero Total Length.

The IPv6 parser drops packets that fail any of these checks.

- An extension header extends beyond the Payload Length or the packet buffer.
- The parser must walk more than 12 supported extension headers.
- An extension header announces Hop-by-Hop Options. Hop-by-Hop Options must
  immediately follow the IPv6 header (:rfc:`8200`, Sections 4 and 4.3).
- A Mobility Header has a Payload Proto value other than No Next Header
  (59) (:rfc:`6275`, Section 9.2).
- A HIP header is shorter than 40 bytes (:rfc:`7401`, Section 5.1).
- A Shim6 payload header declares a length other than eight bytes
  (:rfc:`5533`, Section 5.2).
- A packet with zero Payload Length and initial Hop-by-Hop Options lacks a
  Jumbo Payload option, has a malformed or repeated Jumbo Payload option,
  or includes a Fragment header. The Jumbo Payload Length must exceed
  65,535 bytes and fit in the packet buffer (:rfc:`2675`, Section 3).

When IPv6 Payload Length is nonzero, bpfilter checks the bounds of the
Hop-by-Hop Options header and skips its options.

HIP and Shim6 control headers end the extension walk. Their protocol
numbers are available to ``meta.l4_proto``. Experimental Next Header values
253 and 254 also reach rules as protocol numbers, with their payload left
unparsed (:rfc:`4727`, Section 3.3).

On XDP and TC, bpfilter also drops frames shorter than the 14-byte Ethernet
header, frames with a truncated VLAN tag, and frames with more than 16
in-frame 802.1Q or 802.1ad tags.

Checks during Linux receive processing
--------------------------------------

The tables compare bpfilter's parser with Linux receive processing. Linux
checks TCP and UDP during local delivery, so a Netfilter input chain can see
packets with transport header errors.

.. list-table:: IPv4
    :header-rows: 1
    :widths: 4 4 4

    * - Packet
      - bpfilter
      - Linux
    * - Version other than 4
      - Uses the IPv4 layout when the link layer or hook identifies IPv4.
      - Drops the packet.
    * - Invalid IPv4 header checksum
      - Proceeds with header parsing.
      - Drops the packet.
    * - Total Length exceeds the packet buffer
      - Parses headers that fit in the packet buffer.
      - Drops the packet.
    * - Bytes after Total Length, such as Ethernet padding
      - Limits header reads to Total Length.
      - Trims the packet to Total Length.

See the Linux `IPv4 receive path <https://codebrowser.dev/linux/linux/net/ipv4/ip_input.c.html#ip_rcv_core>`__.

.. list-table:: IPv6
    :header-rows: 1
    :widths: 4 4 4

    * - Packet
      - bpfilter
      - Linux
    * - Version other than 6
      - Uses the IPv6 layout when the link layer or hook identifies IPv6.
      - Drops the packet.
    * - Payload Length exceeds the packet buffer
      - Parses headers that fit in the packet buffer.
      - Drops the packet.
    * - Bytes after a nonzero Payload Length
      - Limits header reads to Payload Length.
      - Trims the packet to the declared payload end.
    * - Payload Length is zero
      - Uses the length in a valid Jumbo Payload option. On skb hooks and
        generic XDP, uses packet bounds for offload buffers with more than
        65,535 bytes of IPv6 payload. TC and cgroup skb also check GSO metadata.
        No Next Header indicates an empty payload. Other cases are dropped.
      - Checks a Jumbo Payload option when present and trims to the length it
        declares. Kernels with support for BIG TCP without Hop-by-Hop Options
        derive the TCP offload payload length from the socket buffer.

See the Linux `IPv6 receive path <https://codebrowser.dev/linux/linux/net/ipv6/ip6_input.c.html#ip6_rcv_core>`__
and `Jumbo Payload option processing <https://codebrowser.dev/linux/linux/net/ipv6/exthdrs.c.html#ipv6_hop_jumbo>`__.

.. list-table:: Transport layer
    :header-rows: 1
    :widths: 4 4 4

    * - Packet
      - bpfilter
      - Linux
    * - TCP Data Offset below 5 or beyond the available data
      - Reads fields from the first 20 bytes if they fit.
      - Drops the packet during TCP receive processing.
    * - UDP Length differs from the available transport data
      - Reads ports from the first 8 bytes if they fit.
      - Drops packets when UDP Length exceeds the available data or is shorter
        than the fixed header. Trims bytes beyond a shorter valid length. The
        IPv6 UDP receive path treats zero UDP Length as the available length.

See the Linux `TCP receive checks <https://codebrowser.dev/linux/linux/net/ipv4/tcp_ipv4.c.html#2178>`__,
`IPv4 UDP receive checks <https://codebrowser.dev/linux/linux/net/ipv4/udp.c.html#2688>`__,
and `IPv6 UDP receive checks <https://codebrowser.dev/linux/linux/net/ipv6/udp.c.html#1089>`__.

Fragments
---------

bpfilter processes the fragments that reach each hook individually. XDP, TC,
and Netfilter chains before defragmentation can see individual fragments.
Cgroup ingress sees the reassembled packet when Linux reassembles it before
socket delivery. Dropping the first fragment prevents reassembly.

- Transport header matchers such as ``tcp.dport`` and ``meta.sport`` use the
  header in the first fragment. Later fragments skip rules that require a
  transport header, including rules with negated transport matchers. If the
  first fragment carries only part of a supported transport header, bpfilter
  drops it. Linux can receive a TCP header split across IPv4 fragments after
  reassembly.
- ``ip4.proto`` and ``meta.l4_proto`` use the IPv4 Protocol field on every
  IPv4 fragment.
- On a later IPv6 fragment, ``meta.l4_proto`` uses the protocol announced
  by the Fragment header if that field identifies the protocol directly.
  If it names another extension, the matcher skips the fragment.
  Reassembly uses the Fragment header from offset zero (:rfc:`8200`,
  Section 4.5).
- ``ip6.nexthdr`` uses the Next Header field of the IPv6 base header on
  every fragment.

Other receive paths
-------------------

- bpfilter evaluates each fragment in isolation. During reassembly, Linux
  discards duplicates individually and rejects datagrams with conflicting
  overlaps. See `IPv4 reassembly <https://codebrowser.dev/linux/linux/net/ipv4/ip_fragment.c.html#378>`__
  and `IPv6 reassembly <https://codebrowser.dev/linux/linux/net/ipv6/reassembly.c.html#232>`__.
- Redirecting a packet to another interface can bypass checks later in the
  original receive path.
- Linux can deliver a copy to raw sockets before transport receive checks.
  See the `IPv4 <https://codebrowser.dev/linux/linux/net/ipv4/ip_input.c.html#ip_protocol_deliver_rcu>`__
  and `IPv6 <https://codebrowser.dev/linux/linux/net/ipv6/ip6_input.c.html#ip6_protocol_deliver_rcu>`__ delivery paths.
- Egress hooks can see malformed packets created by local applications.
  The receiving host applies its own input checks.
