/* SPDX-License-Identifier: GPL-2.0-only */

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include "Chain.hpp"
#include "test.hpp"

static void drop_unreadable_headers(void **state)
{
    (void)state;

    // A VLAN tag lets the TC test runner pass the short IP header to bpfilter.
    auto ipv4 = bft::Ethernet {} / bft::VLAN {} / bft::IPv4 {} / bft::TCP {};
    auto ipv6 = bft::Ethernet {} / bft::VLAN {} / bft::IPv6 {} / bft::TCP {};
    auto tcp = ipv6;

    ipv4.len = ETH_HLEN + bft::VLAN::size() + sizeof(struct iphdr) - 1;
    ipv6.len = ETH_HLEN + bft::VLAN::size() + sizeof(struct ipv6hdr) - 1;
    --tcp.len;

    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("parser_errors", BF_HOOK_XDP, BF_VERDICT_ACCEPT),
        {
            {ipv4, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {ipv6, BF_VERDICT_DROP, {{bft::Error, 1}}},
            {tcp, BF_VERDICT_DROP, {{bft::Error, 1}}},
        });
}

int main()
{
    const CMUnitTest tests[] = {cmocka_unit_test(drop_unreadable_headers)};

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
