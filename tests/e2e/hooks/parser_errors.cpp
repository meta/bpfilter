/* SPDX-License-Identifier: GPL-2.0-only */

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include <utility>

#include "Chain.hpp"
#include "Matcher.hpp"
#include "Rule.hpp"
#include "test.hpp"

static void drop_unreadable_headers(void **state)
{
    (void)state;

    // A VLAN tag lets the TC test runner pass the short IP header to bpfilter.
    auto ipv4 = bft::Ethernet {} / bft::VLAN {} / bft::IPv4 {} / bft::TCP {};
    auto ipv4_short_ihl =
        bft::Ethernet {} / bft::VLAN {} / bft::IPv4 {.ihl = 4};
    auto ipv6 = bft::Ethernet {} / bft::VLAN {} / bft::IPv6 {} / bft::TCP {};
    auto tcp = ipv6;
    auto ipv6_extension =
        bft::Ethernet {} / bft::VLAN {} / bft::IPv6 {} / bft::IPv6HopByHop {};

    ipv4.len = ETH_HLEN + bft::VLAN::size() + sizeof(struct iphdr) - 1;
    ipv6.len = ETH_HLEN + bft::VLAN::size() + sizeof(struct ipv6hdr) - 1;
    ipv6_extension.len =
        ETH_HLEN + bft::VLAN::size() + sizeof(struct ipv6hdr) + 1;
    --tcp.len;

    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("parser_errors", BF_HOOK_XDP, BF_VERDICT_ACCEPT),
        {
            {ipv4, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv4_short_ihl, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv6, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv6_extension, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {tcp, BF_VERDICT_DROP, {{bft::Error, 1}}},
        });
}

static void ipv6_extension_limit(void **state)
{
    auto packet = bft::Ethernet {} / bft::VLAN {} / bft::IPv6 {};
    std::vector<bft::PacketRun> packets;

    (void)state;

    for (int i = 0; i < 12; ++i)
        packet = std::move(packet) / bft::IPv6HopByHop {};

    packets = {
        {packet / bft::TCP {}, BF_VERDICT_ACCEPT, {{0, 1}}},
        {packet / bft::IPv6HopByHop {} / bft::TCP {},
         BF_VERDICT_DROP,
         {{bft::Error, 1}}},
    };

    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_extension_limit", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                     bft_port_be(bft::TCP::kDefaultDport))},
                        bf_counter()),
        packets);

    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_extension_limit", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {bf::Matcher(BF_MATCHER_IP6_NEXTHDR, BF_MATCHER_EQ,
                                     {bft::IPv6HopByHop::ip_proto})},
                        bf_counter()),
        packets);
}

int main()
{
    const CMUnitTest tests[] = {cmocka_unit_test(drop_unreadable_headers),
                                cmocka_unit_test(ipv6_extension_limit)};

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
