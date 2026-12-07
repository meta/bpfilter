/* SPDX-License-Identifier: GPL-2.0-only */

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include <netinet/in.h>
#include <utility>

#include "Chain.hpp"
#include "Matcher.hpp"
#include "Rule.hpp"
#include "test.hpp"

/* All packet hooks support BPF_PROG_TEST_RUN. */
static const std::vector<enum bf_hook> kPacketHooks = {
    BF_HOOK_XDP,
    BF_HOOK_TC_INGRESS,
    BF_HOOK_TC_EGRESS,
    BF_HOOK_NF_PRE_ROUTING,
    BF_HOOK_NF_LOCAL_IN,
    BF_HOOK_NF_FORWARD,
    BF_HOOK_NF_LOCAL_OUT,
    BF_HOOK_NF_POST_ROUTING,
    BF_HOOK_CGROUP_SKB_INGRESS,
    BF_HOOK_CGROUP_SKB_EGRESS,
};

static void drop_unreadable_headers(void **state)
{
    (void)state;

    // A VLAN tag lets the TC test runner pass the short IP header to bpfilter.
    auto ipv4 = bft::Ethernet {} / bft::VLAN {} / bft::IPv4 {} / bft::TCP {};
    auto ipv4_short_ihl =
        bft::Ethernet {} / bft::VLAN {} / bft::IPv4 {.ihl = 4};
    auto ipv6 = bft::Ethernet {} / bft::VLAN {} / bft::IPv6 {} / bft::TCP {};
    auto tcp = ipv6;
    const auto ipv6_extension =
        bft::Ethernet {} / bft::VLAN {} / bft::IPv6 {} / bft::IPv6HopByHop {};
    auto ipv6_extension_prefix = ipv6_extension;
    auto ipv6_short_extension = ipv6_extension;

    ipv4.len = ETH_HLEN + bft::VLAN::size() + sizeof(struct iphdr) - 1;
    ipv6.len = ETH_HLEN + bft::VLAN::size() + sizeof(struct ipv6hdr) - 1;
    ipv6_extension_prefix.len =
        ETH_HLEN + bft::VLAN::size() + sizeof(struct ipv6hdr) + 1;
    --ipv6_short_extension.len;
    --tcp.len;

    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("parser_errors", BF_HOOK_XDP, BF_VERDICT_ACCEPT),
        {
            {ipv4, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv4_short_ihl, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv6, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv6_extension_prefix, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv6_short_extension, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv6_extension,
             BF_VERDICT_ACCEPT,
             {{bft::CounterType::Policy, 1}}},
            {tcp, BF_VERDICT_DROP, {{bft::Error, 1}}},
        });
}

static void ipv6_extension_chain(void **state)
{
    (void)state;

    const auto ipv6 = bft::Ethernet {} / bft::IPv6 {};
    auto packet = ipv6 / bft::IPv6HopByHop {};
    for (int i = 1; i < 12; ++i)
        packet = std::move(packet) / bft::IPv6DstOpts {};

    const std::vector<bft::PacketRun> packets = {
        {packet / bft::TCP {}, BF_VERDICT_ACCEPT, {{0, 1}}},
        {packet / bft::IPv6DstOpts {} / bft::TCP {},
         BF_VERDICT_DROP,
         {{bft::Error, 1}}},
        {ipv6 / bft::IPv6HopByHop {} / bft::IPv6HopByHop {},
         BF_VERDICT_DROP,
         {{bft::Error, 1}}},
        {ipv6 / bft::IPv6DstOpts {} / bft::IPv6HopByHop {},
         BF_VERDICT_DROP,
         {{bft::Error, 1}}},
        {ipv6 / bft::IPv6Fragment {.offset = 1} / bft::IPv6HopByHop {},
         BF_VERDICT_DROP,
         {{bft::Error, 1}}},
    };

    bft::assert_prog_run(
        kPacketHooks,
        bf::Chain("ipv6_extension_chain", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                     bft_port_be(bft::TCP::kDefaultDport))},
                        bf_counter()),
        packets);

    bft::assert_prog_run(
        kPacketHooks,
        bf::Chain("ipv6_extension_chain", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {bf::Matcher(BF_MATCHER_IP6_NEXTHDR, BF_MATCHER_EQ,
                                     {bft::IPv6HopByHop::ip_proto})},
                        bf_counter()),
        packets);
}

static void skip_transport_header_on_later_fragments(void **state)
{
    (void)state;

    const auto eth = bft::Ethernet {};
    const auto port = bft_port_be(bft::TCP::kDefaultDport);

    bft::assert_prog_run(
        kPacketHooks,
        bf::Chain("later_fragments", BF_HOOK_XDP, BF_VERDICT_DROP)
            << bf::Rule(
                   BF_VERDICT_DROP,
                   {bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ, port)},
                   bf_counter())
            << bf::Rule(BF_VERDICT_DROP,
                        {bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ, port,
                                     true)},
                        bf_counter())
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                     {bft::TCP::ip_proto})},
                        bf_counter()),
        {
            {eth / bft::IPv4 {.frag_off = 3} / bft::TCP {},
             BF_VERDICT_ACCEPT,
             {{2, 1}}},
            {eth / bft::IPv6 {} / bft::IPv6Fragment {.offset = 3} / bft::TCP {},
             BF_VERDICT_ACCEPT,
             {{2, 1}}},
            {eth / bft::IPv4 {.frag_off = bft::IPv4::kMoreFragments} /
                 bft::TCP {},
             BF_VERDICT_DROP,
             {{0, 1}}},
            {eth / bft::IPv6 {} / bft::IPv6Fragment {.more = true} /
                 bft::TCP {},
             BF_VERDICT_DROP,
             {{0, 1}}},
        });

    const auto unknown = eth / bft::IPv6 {} / bft::IPv6Fragment {.offset = 3} /
                         bft::IPv6Mobility {};

    bft::assert_prog_run(
        kPacketHooks,
        bf::Chain("later_fragment_extension", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                     {bft::IPv6Mobility::ip_proto})})
            << bf::Rule(BF_VERDICT_DROP,
                        {bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                     {bft::TCP::ip_proto}, true)}),
        {{unknown, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}}});
}

static void mobility_header_is_terminal(void **state)
{
    (void)state;

    const auto packet = bft::Ethernet {} / bft::IPv6 {} / bft::IPv6Mobility {};

    bft::assert_prog_run(
        kPacketHooks,
        bf::Chain("mobility_header", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {bf::Matcher(BF_MATCHER_IP6_NEXTHDR, BF_MATCHER_EQ,
                                     {bft::IPv6Mobility::ip_proto}),
                         bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                     {IPPROTO_NONE})},
                        bf_counter()),
        {
            {packet, BF_VERDICT_ACCEPT, {{0, 1}}},
            {packet / bft::IPv4 {}, BF_VERDICT_DROP, {{bft::Error, 1}}},
        });
}

static void ipv6_payload_length(void **state)
{
    (void)state;

    const auto eth = bft::Ethernet {};
    const auto empty = eth / bft::IPv6 {.payload_len = 0};
    const bft::IPv6HopByHop jumbo {.jumbo_payload_len = 65536};
    auto padded =
        eth / bft::IPv6 {} / bft::IPv6DstOpts {.hdr_ext_len = 1} / bft::TCP {};
    auto short_extension =
        eth / bft::IPv6 {} / bft::IPv6DstOpts {.hdr_ext_len = 1};
    padded.len += 8;
    short_extension.len -= 8;

    bft::assert_prog_run(
        kPacketHooks,
        bf::Chain("ipv6_payload_length", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                     bft_port_be(bft::TCP::kDefaultDport))},
                        bf_counter()),
        {
            {padded, BF_VERDICT_ACCEPT, {{0, 1}}},
            {short_extension, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {eth / bft::IPv6 {.payload_len = 8} /
                 bft::IPv6DstOpts {.hdr_ext_len = 1},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {eth / bft::IPv6 {.payload_len = 19} / bft::TCP {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {eth / bft::IPv6 {.payload_len = 16} /
                 bft::IPv6Fragment {.more = true} / bft::IPv6DstOpts {} /
                 bft::TCP {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {empty, BF_VERDICT_ACCEPT, {{bft::CounterType::Policy, 1}}},
            {empty / bft::TCP {}, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {empty / bft::IPv6HopByHop {} / bft::TCP {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {empty / bft::IPv6HopByHop {.jumbo_payload_len = 28} / bft::TCP {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {empty / jumbo / bft::TCP {}, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {eth / bft::IPv6 {} / jumbo / bft::TCP {},
             BF_VERDICT_ACCEPT,
             {{0, 1}}},
            {empty / bft::IPv6HopByHop {} / bft::IPv6Fragment {.offset = 1} /
                 bft::TCP {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
        });
}

static void ipv4_total_length(void **state)
{
    (void)state;

    const auto eth = bft::Ethernet {};
    auto padded = eth / bft::IPv4 {} / bft::TCP {};
    padded.len += 8;

    bft::assert_prog_run(
        kPacketHooks,
        bf::Chain("ipv4_total_length", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                     bft_port_be(bft::TCP::kDefaultDport))},
                        bf_counter()),
        {
            {padded, BF_VERDICT_ACCEPT, {{0, 1}}},
            {eth / bft::IPv4 {.tot_len = 19},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {eth / bft::IPv4 {.ihl = 6, .tot_len = 20} / bft::IPv4 {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {eth / bft::IPv4 {.tot_len = 39} / bft::TCP {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {eth /
                 bft::IPv4 {.tot_len = 28,
                            .frag_off = bft::IPv4::kMoreFragments} /
                 bft::TCP {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
            {eth / bft::IPv4 {.tot_len = 0} / bft::TCP {},
             BF_VERDICT_DROP,
             {{bft::Error, 1}}},
        });
}

int main()
{
    const CMUnitTest tests[] = {
        cmocka_unit_test(drop_unreadable_headers),
        cmocka_unit_test(ipv6_extension_chain),
        cmocka_unit_test(skip_transport_header_on_later_fragments),
        cmocka_unit_test(mobility_header_is_terminal),
        cmocka_unit_test(ipv6_payload_length),
        cmocka_unit_test(ipv4_total_length)};

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
