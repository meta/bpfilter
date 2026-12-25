/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include "Chain.hpp"
#include "Matcher.hpp"
#include "Rule.hpp"
#include "test.hpp"

extern "C" {
#include <net/if.h>

#include <bpfilter/bpfilter.h>
#include <bpfilter/flavor.h>
#include <bpfilter/hook.h>
}

/**
 * Run a packet on `ifindex` through a chain dropping the packets matching
 * `matcher_ifindex`, and expect a match only if `match` is true.
 */
static void run(const MatcherTest *test, uint32_t matcher_ifindex,
                uint32_t ifindex, bool match)
{
    BFT_CHAIN_SET(bf::Chain("test_meta_iface", test->hook(), BF_VERDICT_ACCEPT)
                  << bf::Rule(BF_VERDICT_DROP,
                              {bf::Matcher(BF_MATCHER_META_IFACE, BF_MATCHER_EQ,
                                           bft_u32_payload(matcher_ifindex))},
                              bf_counter()));

    bft_assert_prog_run(
        "test_meta_iface", test->hook(),
        bft::Ethernet() /
            bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
            bft::TCP {.sport = 12345, .dport = 80},
        match ? test->verdictDrop() : test->verdictAccept(), ifindex);

    bft_assert_counter_eq("test_meta_iface", 0, match ? 1 : 0, -1);
}

static void meta_iface_eq(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);
    const uint32_t lo = if_nametoindex("lo");
    bft::Interface iface;

    assert_int_not_equal(0, lo);

    // No interface has this index
    run(test, UINT_MAX, 0, false);

    /* For a Netfilter program, BPF_PROG_TEST_RUN sets nf_hook_state.out to
     * the loopback interface and leaves nf_hook_state.in unset, whatever the
     * hook is: the input interface can't be tested here, tests/e2e/rules/
     * iif_oif.sh covers it. */
    if (test->hook() == BF_HOOK_NF_PRE_ROUTING ||
        test->hook() == BF_HOOK_NF_LOCAL_IN ||
        test->hook() == BF_HOOK_NF_FORWARD)
        return;

    // By default, BPF_PROG_TEST_RUN uses the loopback interface
    run(test, lo, 0, true);
    run(test, iface.index(), 0, false);

    // Netfilter programs can't run on another interface
    if (bf_hook_to_flavor(test->hook()) == BF_FLAVOR_NF)
        return;

    run(test, iface.index(), iface.index(), true);
    run(test, lo, iface.index(), false);
}

int main()
{
    auto suite = MatcherTestsSuite(BF_MATCHER_META_IFACE);

    suite << MatcherTest(BF_MATCHER_META_IFACE, BF_MATCHER_EQ, meta_iface_eq);

    return suite.run();
}
