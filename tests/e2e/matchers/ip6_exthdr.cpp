/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include "Chain.hpp"
#include "Matcher.hpp"
#include "Rule.hpp"
#include "test.hpp"

extern "C" {
#include <bpfilter/bpfilter.h>
}

namespace
{

constexpr uint8_t kHop = 1U << BF_IPV6_EXTHDR_HOP;
constexpr uint8_t kFrag = 1U << BF_IPV6_EXTHDR_FRAG;
constexpr uint8_t kDst = 1U << BF_IPV6_EXTHDR_DST;
constexpr uint8_t kMh = 1U << BF_IPV6_EXTHDR_MH;

void set_chain(const MatcherTest *test, enum bf_matcher_op op, uint8_t exthdrs,
               bool negate)
{
    BFT_CHAIN_SET(
        bf::Chain("test_ip6_exthdr", test->hook(), BF_VERDICT_ACCEPT)
        << bf::Rule(BF_VERDICT_DROP,
                    {bf::Matcher(BF_MATCHER_IP6_EXTHDR, op, {exthdrs}, negate)},
                    bf_counter()));
}

} // namespace

/**
 * Verify ip6.exthdr any matches packets carrying at least one of the
 * configured extension headers, wherever it is in the chain.
 */
static void ip6_exthdr_any(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);

    const auto eth = bft::Ethernet {};
    const auto tcp = eth / bft::IPv6 {} / bft::TCP {};
    const auto hop_tcp =
        eth / bft::IPv6 {} / bft::IPv6HopByHop {} / bft::TCP {};
    const auto frag_tcp =
        eth / bft::IPv6 {} / bft::IPv6Fragment {} / bft::TCP {};
    const auto hop_dst_frag_tcp = eth / bft::IPv6 {} / bft::IPv6HopByHop {} /
                                  bft::IPv6DstOpts {} / bft::IPv6Fragment {} /
                                  bft::TCP {};
    const auto mobility = eth / bft::IPv6 {} / bft::IPv6Mobility {};
    const auto ipv4_tcp = eth / bft::IPv4 {} / bft::TCP {};
    // Later fragments: the Fragment header announces a header the packet
    // doesn't carry, the bytes that follow are fragment data.
    const auto later_frag_tcp =
        eth / bft::IPv6 {} / bft::IPv6Fragment {.offset = 3} / bft::TCP {};
    const auto later_frag_dst = eth / bft::IPv6 {} / bft::IPv6HopByHop {} /
                                bft::IPv6Fragment {.offset = 3} /
                                bft::IPv6DstOpts {} / bft::TCP {};

    set_chain(test, BF_MATCHER_ANY, kFrag, false);

    // Fragment header in first position.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), frag_tcp,
                        test->verdictDrop());
    // Fragment header later in the chain.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_dst_frag_tcp,
                        test->verdictDrop());
    // Later fragments carry a Fragment header.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), later_frag_tcp,
                        test->verdictDrop());
    // No Fragment header.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), mobility,
                        test->verdictAccept());
    // Not an IPv6 packet.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), ipv4_tcp,
                        test->verdictAccept());
    bft_assert_counter_eq("test_ip6_exthdr", 0, 3, -1);

    // Any of multiple headers.
    set_chain(test, BF_MATCHER_ANY, kDst | kMh, false);

    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_dst_frag_tcp,
                        test->verdictDrop());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), mobility,
                        test->verdictDrop());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), tcp,
                        test->verdictAccept());
    // The Destination Options header announced by a later fragment isn't
    // part of the packet.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), later_frag_dst,
                        test->verdictAccept());
    bft_assert_counter_eq("test_ip6_exthdr", 0, 2, -1);

    // The headers walked before the Fragment header of a later fragment are
    // found.
    set_chain(test, BF_MATCHER_ANY, kHop, false);

    bft_assert_prog_run("test_ip6_exthdr", test->hook(), later_frag_dst,
                        test->verdictDrop());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), later_frag_tcp,
                        test->verdictAccept());
    bft_assert_counter_eq("test_ip6_exthdr", 0, 1, -1);

    // Negation: none of the headers is present.
    set_chain(test, BF_MATCHER_ANY, kFrag | kDst, true);

    bft_assert_prog_run("test_ip6_exthdr", test->hook(), tcp,
                        test->verdictDrop());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_tcp,
                        test->verdictDrop());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), frag_tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_dst_frag_tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), later_frag_dst,
                        test->verdictAccept());
    // A negated matcher still only applies to IPv6 packets.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), ipv4_tcp,
                        test->verdictAccept());
    bft_assert_counter_eq("test_ip6_exthdr", 0, 2, -1);

    // Negation on a later fragment: the announced Destination Options header
    // is absent from the packet.
    set_chain(test, BF_MATCHER_ANY, kDst, true);

    bft_assert_prog_run("test_ip6_exthdr", test->hook(), later_frag_dst,
                        test->verdictDrop());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_dst_frag_tcp,
                        test->verdictAccept());
    bft_assert_counter_eq("test_ip6_exthdr", 0, 1, -1);
}

/**
 * Verify ip6.exthdr all matches packets carrying every configured extension
 * header.
 */
static void ip6_exthdr_all(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);

    const auto eth = bft::Ethernet {};
    const auto tcp = eth / bft::IPv6 {} / bft::TCP {};
    const auto hop_tcp =
        eth / bft::IPv6 {} / bft::IPv6HopByHop {} / bft::TCP {};
    const auto hop_frag_tcp = eth / bft::IPv6 {} / bft::IPv6HopByHop {} /
                              bft::IPv6Fragment {} / bft::TCP {};
    const auto hop_dst_frag_tcp = eth / bft::IPv6 {} / bft::IPv6HopByHop {} /
                                  bft::IPv6DstOpts {} / bft::IPv6Fragment {} /
                                  bft::TCP {};
    const auto ipv4_tcp = eth / bft::IPv4 {} / bft::TCP {};

    set_chain(test, BF_MATCHER_ALL, kHop | kFrag, false);

    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_frag_tcp,
                        test->verdictDrop());
    // Extra headers don't prevent a match.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_dst_frag_tcp,
                        test->verdictDrop());
    // Only one of the headers.
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), ipv4_tcp,
                        test->verdictAccept());
    bft_assert_counter_eq("test_ip6_exthdr", 0, 2, -1);

    // Negation: at least one of the headers is missing.
    set_chain(test, BF_MATCHER_ALL, kHop | kFrag, true);

    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_tcp,
                        test->verdictDrop());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), tcp,
                        test->verdictDrop());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_frag_tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), hop_dst_frag_tcp,
                        test->verdictAccept());
    bft_assert_prog_run("test_ip6_exthdr", test->hook(), ipv4_tcp,
                        test->verdictAccept());
    bft_assert_counter_eq("test_ip6_exthdr", 0, 2, -1);
}

int main()
{
    auto suite = MatcherTestsSuite(BF_MATCHER_IP6_EXTHDR);

    suite << MatcherTest(BF_MATCHER_IP6_EXTHDR, BF_MATCHER_ANY, ip6_exthdr_any);
    suite << MatcherTest(BF_MATCHER_IP6_EXTHDR, BF_MATCHER_ALL, ip6_exthdr_all);

    return suite.run();
}
