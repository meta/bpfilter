/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2026 Meta Platforms, Inc. and affiliates.
 */

#include <chrono>
#include <cstdint>
#include <thread>

#include "Chain.hpp"
#include "Matcher.hpp"
#include "Rule.hpp"
#include "test.hpp"

extern "C" {
#include <bpfilter/bpfilter.h>
#include <bpfilter/limit.h>
}

/**
 * Verify meta.limit eq matches the first `limit` packets of the window, then
 * stops matching.
 */
static void meta_limit_eq(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);

    const auto kPkt = bft::Ethernet() /
                      bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
                      bft::TCP {.sport = 12345, .dport = 80};
    bf::Chain chain("test_meta_limit", test->hook(), BF_VERDICT_ACCEPT);
    uint32_t id = chain.addLimit(3, UINT32_MAX);

    BFT_CHAIN_SET(
        chain << bf::Rule(BF_VERDICT_DROP,
                          {bf::Matcher(BF_MATCHER_META_LIMIT, BF_MATCHER_EQ,
                                       bft_u32_payload(id))},
                          bf_counter()));

    for (int i = 0; i < 3; ++i)
        bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                            test->verdictDrop());

    bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                        test->verdictAccept());

    bft_assert_counter_eq("test_meta_limit", 0, 3, -1);
}

/**
 * Verify negated meta.limit only matches once the limit is exceeded.
 */
static void meta_limit_not_eq(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);

    const auto kPkt = bft::Ethernet() /
                      bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
                      bft::TCP {.sport = 12345, .dport = 80};
    bf::Chain chain("test_meta_limit", test->hook(), BF_VERDICT_ACCEPT);
    uint32_t id = chain.addLimit(3, UINT32_MAX);

    BFT_CHAIN_SET(
        chain << bf::Rule(BF_VERDICT_DROP,
                          {bf::Matcher(BF_MATCHER_META_LIMIT, BF_MATCHER_EQ,
                                       bft_u32_payload(id), true)},
                          bf_counter()));

    for (int i = 0; i < 3; ++i)
        bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                            test->verdictAccept());

    bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                        test->verdictDrop());

    bft_assert_counter_eq("test_meta_limit", 0, 1, -1);
}

/**
 * Verify the matcher payload is the index of the ratelimit in the chain: two
 * rules reference two distinct ratelimits and are limited independently.
 */
static void meta_limit_multiple(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);

    const auto kPkt = bft::Ethernet() /
                      bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
                      bft::TCP {.sport = 12345, .dport = 80};
    bf::Chain chain("test_meta_limit", test->hook(), BF_VERDICT_ACCEPT);
    uint32_t first = chain.addLimit(1, UINT32_MAX);
    uint32_t second = chain.addLimit(3, UINT32_MAX);

    assert_int_equal(0, first);
    assert_int_equal(1, second);

    // Rule 0 accepts packets while under limit 1, rule 1 drops while under 3.
    BFT_CHAIN_SET(
        chain << bf::Rule(BF_VERDICT_ACCEPT,
                          {bf::Matcher(BF_MATCHER_META_LIMIT, BF_MATCHER_EQ,
                                       bft_u32_payload(first))},
                          bf_counter())
              << bf::Rule(BF_VERDICT_DROP,
                          {bf::Matcher(BF_MATCHER_META_LIMIT, BF_MATCHER_EQ,
                                       bft_u32_payload(second))},
                          bf_counter()));

    // Packet 1: rule 0 matches (ACCEPT).
    bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                        test->verdictAccept());
    // Packets 2 and 3: rule 0 exceeded, rule 1 matches (DROP).
    bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                        test->verdictDrop());
    bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                        test->verdictDrop());

    bft_assert_counter_eq("test_meta_limit", 0, 1, -1);
    bft_assert_counter_eq("test_meta_limit", 1, 2, -1);
}

/**
 * Verify the window resets `duration` after it started, even if packets keep
 * arriving in the meantime.
 */
static void meta_limit_reset(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);

    const auto kPkt = bft::Ethernet() /
                      bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
                      bft::TCP {.sport = 12345, .dport = 80};
    bf::Chain chain("test_meta_limit", test->hook(), BF_VERDICT_ACCEPT);
    uint32_t id = chain.addLimit(1, BF_TIME_S);

    BFT_CHAIN_SET(
        chain << bf::Rule(BF_VERDICT_DROP,
                          {bf::Matcher(BF_MATCHER_META_LIMIT, BF_MATCHER_EQ,
                                       bft_u32_payload(id))},
                          bf_counter()));

    bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                        test->verdictDrop());

    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                        test->verdictAccept());

    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    bft_assert_prog_run("test_meta_limit", test->hook(), kPkt,
                        test->verdictDrop());

    bft_assert_counter_eq("test_meta_limit", 0, 2, -1);
}

static void meta_limit(void **state)
{
    meta_limit_eq(state);
    meta_limit_not_eq(state);
    meta_limit_multiple(state);
    meta_limit_reset(state);
}

int main()
{
    auto suite = MatcherTestsSuite(BF_MATCHER_META_LIMIT);

    suite << MatcherTest(BF_MATCHER_META_LIMIT, BF_MATCHER_EQ, meta_limit);

    return suite.run();
}
