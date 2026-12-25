/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include <arpa/inet.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <netinet/in.h>
#include <vector>

#include "Chain.hpp"
#include "Matcher.hpp"
#include "Packet.hpp"
#include "Rule.hpp"
#include "test.hpp"

extern "C" {
#include <bpfilter/bpfilter.h>
}

namespace
{

std::vector<uint8_t> bft_meta_bytes(enum bf_matcher_bytes_anchor anchor,
                                    uint16_t offset,
                                    const std::vector<uint8_t> &data)
{
    struct bf_matcher_bytes payload = {};

    payload.anchor = anchor;
    payload.offset = offset;
    payload.len = static_cast<uint8_t>(data.size());
    std::memcpy(payload.data, data.data(), data.size());

    auto *raw = reinterpret_cast<const uint8_t *>(&payload);
    return {raw, raw + sizeof(payload)};
}

bft::Packet make_ipv4_with_payload(size_t payload_len)
{
    auto pkt = bft::Ethernet {} /
               bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
               bft::TCP {.sport = 12345, .dport = 80};
    const size_t base = pkt.len;

    for (size_t i = 0; i < payload_len; ++i)
        pkt.data[base + i] = static_cast<uint8_t>(0x10U + i);

    pkt.len += payload_len;

    // Update IPv4 total length so ip_payload_end covers the appended payload.
    uint16_t tot_len = htons(static_cast<uint16_t>(pkt.len - ETH_HLEN));
    std::memcpy(&pkt.data[ETH_HLEN + offsetof(struct iphdr, tot_len)], &tot_len,
                sizeof(tot_len));

    return pkt;
}

bft::Packet make_ipv6_with_payload(size_t payload_len)
{
    auto pkt = bft::Ethernet {} /
               bft::IPv6 {.saddr = "2001:db8::1", .daddr = "2001:db8::2"} /
               bft::UDP {.sport = 12345, .dport = 53};
    const size_t base = pkt.len;

    for (size_t i = 0; i < payload_len; ++i)
        pkt.data[base + i] = static_cast<uint8_t>(0x40U + i);

    pkt.len += payload_len;

    // Update IPv6 payload length.
    uint16_t ip6_len = htons(
        static_cast<uint16_t>(pkt.len - ETH_HLEN - sizeof(struct ipv6hdr)));
    std::memcpy(&pkt.data[ETH_HLEN + offsetof(struct ipv6hdr, payload_len)],
                &ip6_len, sizeof(ip6_len));

    return pkt;
}

} // namespace

static void meta_bytes_eq(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);
    const enum bf_hook hook = test->hook();
    const bool has_l2 = bf_hook_to_flavor(hook) == BF_FLAVOR_XDP ||
                        bf_hook_to_flavor(hook) == BF_FLAVOR_TC;

    // 1. L3 anchor on IPv4 (saddr at l3+12) and IPv6 (daddr prefix at l3+24)
    {
        auto ip4_match =
            bft::Ethernet {} /
            bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
            bft::TCP {};
        auto ip4_other =
            bft::Ethernet {} /
            bft::IPv4 {.saddr = "192.0.2.9", .daddr = "192.0.2.2"} /
            bft::TCP {};
        auto ip6_match =
            bft::Ethernet {} /
            bft::IPv6 {.saddr = "2001:db8::1", .daddr = "2001:db8::2"} /
            bft::TCP {};

        bft::assert_prog_run(
            bf::Chain("meta_bytes_l3", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(BF_VERDICT_DROP,
                            {bf::Matcher(
                                BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L3, 12,
                                               {0xc0, 0x00, 0x02, 0x01}))},
                            bf_counter())
                << bf::Rule(BF_VERDICT_DROP,
                            {bf::Matcher(
                                BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L3, 24,
                                               {0x20, 0x01, 0x0d, 0xb8}))},
                            bf_counter()),
            {
                {ip4_match, BF_VERDICT_DROP, {{0, 1}}},
                {ip4_other, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                {ip6_match, BF_VERDICT_DROP, {{1, 1}}},
            });
    }

    // 2. L4 anchor on TCP/UDP (dport at l4+2, unaligned offset l4+1)
    {
        auto tcp_80 = bft::Ethernet {} / bft::IPv4 {} /
                      bft::TCP {.sport = 0x1234, .dport = 80};
        auto tcp_443 = bft::Ethernet {} / bft::IPv4 {} /
                       bft::TCP {.sport = 0x1234, .dport = 443};
        auto udp_53 = bft::Ethernet {} / bft::IPv6 {} /
                      bft::UDP {.sport = 0x1234, .dport = 53};

        bft::assert_prog_run(
            bf::Chain("meta_bytes_l4", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   1, {0x34, 0x00, 0x50}))},
                       bf_counter())
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   2, {0x00, 0x35}))},
                       bf_counter()),
            {
                {tcp_80, BF_VERDICT_DROP, {{0, 1}}},
                {tcp_443, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                {udp_53, BF_VERDICT_DROP, {{1, 1}}},
            });
    }

    // 3. Chunk lengths (1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 63, 64), reads beyond
    // cached header slices, and negation where only first/middle/last byte
    // differs.
    {
        const auto base_pkt = make_ipv4_with_payload(80);
        const size_t l4_start = ETH_HLEN + sizeof(struct iphdr);
        const uint16_t slice_off = 24; // Past BF_L4_SLICE_LEN (24)
        const std::vector<size_t> lengths = {1, 2, 3,  4,  5,  7,
                                             8, 9, 15, 16, 63, 64};

        for (size_t len: lengths) {
            std::vector<uint8_t> pattern(
                base_pkt.data.begin() + l4_start + slice_off,
                base_pkt.data.begin() + l4_start + slice_off + len);
            auto diff_first = base_pkt;
            auto diff_mid = base_pkt;
            auto diff_last = base_pkt;

            diff_first.data[l4_start + slice_off] ^= 0xffU;
            diff_mid.data[l4_start + slice_off + (len / 2)] ^= 0xffU;
            diff_last.data[l4_start + slice_off + len - 1] ^= 0xffU;

            // eq
            bft::assert_prog_run(
                bf::Chain("meta_bytes_len_eq", hook, BF_VERDICT_ACCEPT)
                    << bf::Rule(BF_VERDICT_DROP,
                                {bf::Matcher(
                                    BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   slice_off, pattern))},
                                bf_counter()),
                {
                    {base_pkt, BF_VERDICT_DROP, {{0, 1}}},
                    {diff_first, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                    {diff_mid, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                    {diff_last, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                });

            // not eq (must match when ONLY first, middle, or last byte differs)
            bft::assert_prog_run(
                bf::Chain("meta_bytes_len_ne", hook, BF_VERDICT_ACCEPT)
                    << bf::Rule(BF_VERDICT_DROP,
                                {bf::Matcher(
                                    BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   slice_off, pattern),
                                    true)},
                                bf_counter()),
                {
                    {base_pkt, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                    {diff_first, BF_VERDICT_DROP, {{0, 1}}},
                    {diff_mid, BF_VERDICT_DROP, {{0, 1}}},
                    {diff_last, BF_VERDICT_DROP, {{0, 1}}},
                });
        }
    }

    // 4. Exact packet boundaries and IP length bounding (Ethernet padding)
    {
        auto pkt = make_ipv6_with_payload(8);
        const size_t l4_start = ETH_HLEN + sizeof(struct ipv6hdr);
        // UDP (8B) + payload (8B) = 16B after L4 start
        std::vector<uint8_t> tail(pkt.data.begin() + l4_start + 12,
                                  pkt.data.begin() + l4_start + 16);
        auto tail_diff = tail;
        tail_diff[3] ^= 0xffU;

        // Add 8 bytes of trailing padding beyond declared IPv6 Payload Length
        auto padded = pkt;
        for (size_t i = 0; i < 8; ++i)
            padded.data[padded.len + i] = static_cast<uint8_t>(0xaaU + i);
        padded.len += 8;

        // Exact end (offset 12, len 4 -> end 16 == IP payload end) matches
        bft::assert_prog_run(
            bf::Chain("meta_bytes_boundary", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   12, tail))},
                       bf_counter()),
            {
                {pkt, BF_VERDICT_DROP, {{0, 1}}},
                {padded, BF_VERDICT_DROP, {{0, 1}}},
            });

        // 1 byte past IP payload end (offset 13, len 4 -> end 17 > 16):
        // must NOT match even with trailing padding and even under `not eq`
        bft::assert_prog_run(
            bf::Chain("meta_bytes_oob", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   13, tail_diff))},
                       bf_counter())
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   13, tail_diff),
                                    true)},
                       bf_counter())
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L3,
                                                   56, {0xaa, 0xab}),
                                    true)},
                       bf_counter()),
            {
                {pkt, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                {padded, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
            });
    }

    // 5. IPv4 with options (ihl = 6 -> 24-byte IPv4 header)
    {
        auto pkt = bft::Ethernet {} / bft::IPv4 {.ihl = 6} / bft::TCP {};
        // Shift the TCP header forward by 4 bytes to make room for IPv4 options
        const size_t opt_off = ETH_HLEN + sizeof(struct iphdr);
        const size_t tcp_len = bft::TCP::size();

        std::memmove(&pkt.data[opt_off + 4], &pkt.data[opt_off], tcp_len);
        pkt.data[opt_off + 0] = 0x01;
        pkt.data[opt_off + 1] = 0x01;
        pkt.data[opt_off + 2] = 0x01;
        pkt.data[opt_off + 3] = 0x01;
        pkt.len += 4;

        uint16_t tot_len = htons(static_cast<uint16_t>(pkt.len - ETH_HLEN));
        std::memcpy(&pkt.data[ETH_HLEN + offsetof(struct iphdr, tot_len)],
                    &tot_len, sizeof(tot_len));

        // l4+2 must read TCP dport (80 = 0x00, 0x50), past the 4-byte options
        bft::assert_prog_run(
            bf::Chain("meta_bytes_ip4_opts", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   2, {0x00, 0x50}))},
                       bf_counter()),
            {{pkt, BF_VERDICT_DROP, {{0, 1}}}});
    }

    // 6. IPv6 with extension headers (Hop-by-Hop + DstOpts)
    {
        auto pkt = bft::Ethernet {} / bft::IPv6 {} / bft::IPv6HopByHop {} /
                   bft::IPv6DstOpts {} /
                   bft::UDP {.sport = 1111, .dport = 2222};

        bft::assert_prog_run(
            bf::Chain("meta_bytes_ip6_ext", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   2, {0x08, 0xae}))},
                       bf_counter()),
            {{pkt, BF_VERDICT_DROP, {{0, 1}}}});
    }

    // 7. Unknown L4 protocol (experimental protocol 253) still locates L4
    {
        auto ip4_exp = make_ipv4_with_payload(0);
        ip4_exp.data[ETH_HLEN + offsetof(struct iphdr, protocol)] = 253;
        ip4_exp.data[ETH_HLEN + sizeof(struct iphdr) + 0] = 0xca;
        ip4_exp.data[ETH_HLEN + sizeof(struct iphdr) + 1] = 0xfe;

        auto ip6_exp =
            bft::Ethernet {} / bft::IPv6 {} / bft::IPv6DstOpts {} / bft::TCP {};
        const size_t ext_off = ETH_HLEN + sizeof(struct ipv6hdr);
        const size_t l4_off = ext_off + bft::IPv6DstOpts {}.size();
        ip6_exp.data[ext_off] = 253; // DstOpts.nexthdr = 253
        ip6_exp.data[l4_off + 0] = 0xca;
        ip6_exp.data[l4_off + 1] = 0xfe;

        bft::assert_prog_run(
            bf::Chain("meta_bytes_unknown_l4", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   0, {0xca, 0xfe}))},
                       bf_counter()),
            {
                {ip4_exp, BF_VERDICT_DROP, {{0, 1}}},
                {ip6_exp, BF_VERDICT_DROP, {{0, 1}}},
            });
    }

    // 8. Non-first fragments and IPPROTO_NONE / Mobility Header skip l4
    // (including `not eq`), while l3 still matches the IP header.
    {
        auto ip4_later = bft::Ethernet {} / bft::IPv4 {.frag_off = 3} /
                         bft::TCP {.dport = 80};
        auto ip6_later = bft::Ethernet {} / bft::IPv6 {} /
                         bft::IPv6Fragment {.offset = 3} /
                         bft::TCP {.dport = 80};
        auto ip6_mh = bft::Ethernet {} / bft::IPv6 {} / bft::IPv6Mobility {};
        auto ip6_none = bft::Ethernet {} / bft::IPv6 {.payload_len = 0};
        auto ip6_none_trailing = make_ipv6_with_payload(0);
        ip6_none_trailing.data[ETH_HLEN + offsetof(struct ipv6hdr, nexthdr)] =
            IPPROTO_NONE;

        bft::assert_prog_run(
            bf::Chain("meta_bytes_no_l4", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   0, {0x00, 0x50}))},
                       bf_counter())
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   0, {0x00, 0x50}),
                                    true)},
                       bf_counter()),
            {
                {ip4_later, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                {ip6_later, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                {ip6_mh, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                {ip6_none, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
                {ip6_none_trailing, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
            });

        // l3 still matches on non-first IPv4 fragment (version+IHL = 0x45)
        bft::assert_prog_run(
            bf::Chain("meta_bytes_frag_l3", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L3,
                                                   0, {0x45}))},
                       bf_counter()),
            {{ip4_later, BF_VERDICT_DROP, {{0, 1}}}});
    }

    if (!has_l2)
        return;

    // 9. XDP/TC: VLAN-tagged IPv4 skips the VLAN header for both l3 and l4
    {
        auto vlan_pkt = bft::Ethernet {} / bft::VLAN {} /
                        bft::IPv4 {.saddr = "192.0.2.1"} /
                        bft::TCP {.dport = 80};

        bft::assert_prog_run(
            bf::Chain("meta_bytes_vlan", hook, BF_VERDICT_ACCEPT) << bf::Rule(
                BF_VERDICT_DROP,
                {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                             bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L3, 12,
                                            {0xc0, 0x00, 0x02, 0x01})),
                 bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                             bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4, 2,
                                            {0x00, 0x50}))},
                bf_counter()),
            {{vlan_pkt, BF_VERDICT_DROP, {{0, 1}}}});
    }

    // 10. XDP/TC: non-IP ARP frame matches l3 (and bounds by frame length)
    // and skips l4 (including `not eq`).
    {
        auto arp = bft::Ethernet {} / bft::IPv4 {};
        arp.data[12] = 0x08;
        arp.data[13] = 0x06; // ETH_P_ARP
        // ARP opcode = 0x0001 at L3+6
        arp.data[ETH_HLEN + 6] = 0x00;
        arp.data[ETH_HLEN + 7] = 0x01;

        bft::assert_prog_run(
            bf::Chain("meta_bytes_arp_l4", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   0, {0x00, 0x01}))},
                       bf_counter())
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L4,
                                                   0, {0x00, 0x01}),
                                    true)},
                       bf_counter()),
            {{arp, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}}});

        bft::assert_prog_run(
            bf::Chain("meta_bytes_arp_l3", hook, BF_VERDICT_ACCEPT) << bf::Rule(
                BF_VERDICT_DROP,
                {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                             bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L3, 6,
                                            {0x00, 0x01}))},
                bf_counter()),
            {{arp, BF_VERDICT_DROP, {{0, 1}}}});

        // Out-of-bounds read on ARP frame doesn't match even under `not eq`
        bft::assert_prog_run(
            bf::Chain("meta_bytes_arp_oob", hook, BF_VERDICT_ACCEPT)
                << bf::Rule(
                       BF_VERDICT_DROP,
                       {bf::Matcher(BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                    bft_meta_bytes(BF_MATCHER_BYTES_ANCHOR_L3,
                                                   100, {0x00}),
                                    true)},
                       bf_counter()),
            {{arp, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}}});
    }
}

int main()
{
    auto suite = MatcherTestsSuite(BF_MATCHER_META_BYTES);

    suite << MatcherTest(BF_MATCHER_META_BYTES, BF_MATCHER_EQ, meta_bytes_eq);

    return suite.run();
}
