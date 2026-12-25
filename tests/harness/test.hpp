/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2026 Meta Platforms, Inc. and affiliates.
 */

#pragma once

#include <algorithm>
#include <climits>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "Packet.hpp"

extern "C" {
// clang-format off
#include <stdarg.h> // NOLINT: required by cmocka.h
#include <stddef.h> // NOLINT: required by cmocka.h
#include <stdint.h> // NOLINT: required by cmocka.h
#include <setjmp.h> // NOLINT: required by cmocka.h
#include <cmocka.h> // NOLINT: required by cmocka.h
// clang-format on

#include <linux/if_ether.h>

#include <arpa/inet.h>

#include <bpfilter/bpf.h>
#include <bpfilter/bpfilter.h>
#include <bpfilter/ctx.h>
#include <bpfilter/flavor.h>
#include <bpfilter/hook.h>
#include <bpfilter/logger.h>
#include <bpfilter/matcher.h>
#include <bpfilter/runtime.h>
#include <bpfilter/verdict.h>

#include "test.h"
}

/* Declared, not included: Chain.hpp includes <linux/in6.h> through
 * <bpfilter/runtime.h>, which must come after <arpa/inet.h>. Otherwise
 * <linux/in.h> conflicts with <netinet/in.h> in test.cpp. */
namespace bf
{
class Chain;
} // namespace bf

namespace bft
{

/**
 * @brief Chain counter that does not belong to a rule.
 */
enum class CounterType : uint8_t
{
    /// Packets that reached the chain's policy.
    Policy,
    /// Packets that the program failed to process.
    Error,
};

// Allow `bft::Error` instead of `bft::CounterType::Error`
using enum CounterType;

/**
 * @brief Network interface created for a test, and deleted with the object.
 *
 * The interface is one end of a veth pair in the current network namespace.
 * Use it to run a packet on an interface other than the loopback one, see
 * `bft_assert_prog_run`.
 */
class Interface
{
private:
    std::string _name;
    uint32_t _index = 0;

public:
    Interface();
    ~Interface();

    Interface(const Interface &) = delete;
    Interface &operator=(const Interface &) = delete;

    [[nodiscard]] uint32_t index() const
    {
        return _index;
    }
};

/// Index of a rule, or a counter that does not belong to a rule.
using CounterId = std::variant<int, CounterType>;

/**
 * @brief Expected value of a chain counter after a packet.
 *
 * The constructor allows positional braced lists, such as `{0, 1}`.
 */
struct Counter
{
    Counter(CounterId id, uint64_t npkt,
            std::optional<uint64_t> nbytes = std::nullopt):
        id {id},
        npkt {npkt},
        nbytes {nbytes}
    {}

    CounterId id;

    /// Expected counter value in packets.
    uint64_t npkt;

    /** Expected counter value in bytes. If unset, calculated using the packet
     * size. */
    std::optional<uint64_t> nbytes;
};

/**
 * @brief Expected values of the counters of a chain after a packet.
 *
 * Each listed counter must exist. A braced list, such as `{{0, 1}}`, is exact:
 * every counter that is not listed must be 0.
 */
struct Counters: std::vector<Counter>
{
    using std::vector<Counter>::vector;

    /// If set, every counter that is not listed must be 0.
    bool exact = true;
};

/**
 * @brief Expected values of the listed counters of a chain after a packet.
 * The other counters are not compared.
 */
struct ListedCounters: Counters
{
    ListedCounters(std::initializer_list<Counter> counters = {}):
        Counters(counters)
    {
        exact = false;
    }
};

/**
 * @brief Packet to run through a program, with the expected verdict and
 * counters.
 *
 * The constructor allows positional braced lists, such as
 * `{pkt, BF_VERDICT_ACCEPT, {{0, 1}}}`.
 */
struct PacketRun
{
    PacketRun(Packet pkt, enum bf_verdict verdict,
              Counters counters = ListedCounters {}):
        pkt {std::move(pkt)},
        verdict {verdict},
        counters {std::move(counters)}
    {}

    Packet pkt;

    /** Expected verdict: `BF_VERDICT_ACCEPT`, `BF_VERDICT_DROP`, or
     * `BF_VERDICT_NEXT`. */
    enum bf_verdict verdict;

    /// Counter values after this packet. Not compared by default.
    Counters counters;
};

/**
 * @brief Run each packet through a new copy of a chain, and assert the
 * verdict and the counter values.
 *
 * For each packet, the chain is set, the packet runs through its program, and
 * the chain is flushed. Only that packet goes through the chain, so the
 * counter values come from that packet alone. The chain is set without hook
 * options, so it is not attached.
 *
 * Every packet runs, even after a mismatch: each mismatch is printed with the
 * packet's index in `packets` and the hook, then the test fails.
 *
 * @param chain Chain to set. The chain's hook defines the input conventions,
 *        see `bft_assert_prog_run`.
 * @param packets Packets to run, in order.
 */
void assert_prog_run(const bf::Chain &chain,
                     const std::vector<PacketRun> &packets);

/**
 * @brief Run `assert_prog_run` once for each hook in `hooks`.
 *
 * Each run uses a copy of `chain` that has the hook of the run. The hook of
 * `chain` is not used.
 * The test fails after all the hooks ran.
 *
 * @param hooks Hooks to set the chain on, in order.
 * @param chain Chain to set.
 * @param packets Packets to run on each hook, in order.
 */
void assert_prog_run(const std::vector<enum bf_hook> &hooks, bf::Chain chain,
                     const std::vector<PacketRun> &packets);

} // namespace bft

/** @brief Per-test setup: flush the ruleset so each test starts clean. */
int bft_matcher_test_setup(void **state);

/** @brief Per-test teardown: flush the ruleset to clean up after the test. */
int bft_matcher_test_teardown(void **state);

/** @brief Set up an end-to-end test group with a unique BPF directory. */
int bft_e2e_setup(void **state);

/** @brief Flush the test group's ruleset and remove its BPF directory. */
int bft_e2e_teardown(void **state);

/**
 * @brief Build a chain from a `bf::Chain` expression, install it, and assert
 * success.
 *
 * Usage: `BFT_CHAIN_SET(bf::Chain("name", hook, policy) << rule1 << rule2);`
 */
#define BFT_CHAIN_SET(chain_expr)                                              \
    do {                                                                       \
        auto _bft_chain = (chain_expr).get();                                  \
        assert_int_equal(0, bf_chain_set(_bft_chain.get(), nullptr));          \
    } while (0)

/**
 * @brief Run a packet through a chain's BPF program and assert the return
 * value.
 *
 * BPF_PROG_TEST_RUN requires different inputs depending on the hook type:
 * - XDP/TC: raw L2 packet data, no context.
 * - cgroup_skb: raw L2 packet data, no context.
 * - NF (LOCAL_OUT): L3 packet data (no Ethernet header) + nf_hook_state
 *   context with pf and hook fields. The kernel sets skb->protocol from pf.
 * - NF (all others): L2 packet data (with Ethernet header) + nf_hook_state
 *   context. The kernel calls eth_type_trans() to consume the Ethernet header
 *   and validates that the ethertype matches pf.
 *
 * By default, the kernel runs the program as if the packet was received or
 * sent on the loopback interface of the current network namespace. XDP, TC,
 * and cgroup_skb programs can use another interface, through a `xdp_md` or
 * `__sk_buff` context. Netfilter programs always use the loopback interface.
 *
 * @param chain_name Name of the chain to run the packet through.
 * @param hook Hook the chain is attached to.
 * @param pkt Packet to run.
 * @param expected Expected return value of the program.
 * @param ifindex Index of the interface the packet is received or sent on.
 *        If 0, use the loopback interface. Must be 0 for Netfilter hooks.
 */
void bft_assert_prog_run(const char *chain_name, enum bf_hook hook,
                         const bft::Packet &pkt, int expected,
                         uint32_t ifindex = 0);

/**
 * @brief Run a packet through a chain's BPF program `runs` times and count
 * the runs that returned `verdict`.
 *
 * Same input conventions as bft_assert_prog_run(). Intended for matchers
 * whose result is random per run (e.g. meta.probability), where a single
 * verdict is not meaningful but the match rate over many runs is.
 *
 * @return Number of runs (out of `runs`) that returned `verdict`.
 */
size_t bft_prog_run_count(const char *chain_name, enum bf_hook hook,
                          const bft::Packet &pkt, size_t runs, int verdict);

struct bft_log_capture
{
    std::vector<struct bf_log> entries;
};

int bft_capture_log(void *ctx, void *data, size_t size);

void bft_assert_log_address(const uint8_t *actual, int family,
                            const char *expected);

/** @brief Get the ID of the BPF map referred to by `fd`. */
uint32_t bft_map_id(int fd);

/**
 * @brief Encode a port number as a 2-byte big-endian payload.
 *
 * Produces the wire encoding expected by TCP/UDP/meta sport and dport
 * matchers.
 */
static inline std::vector<uint8_t> bft_port_be(uint16_t port)
{
    uint16_t net = htobe16(port);
    auto *ptr = reinterpret_cast<uint8_t *>(&net);
    return {ptr[0], ptr[1]};
}

/**
 * @brief Encode a port range [min, max] as a 4-byte host-order payload.
 *
 * Both bounds are consecutive uint16_t values in host byte order, as
 * expected by BF_MATCHER_RANGE for port matchers.
 */
static inline std::vector<uint8_t> bft_port_range(uint16_t min, uint16_t max)
{
    std::vector<uint8_t> payload(sizeof(min) * 2);
    std::memcpy(payload.data(), &min, sizeof(min));
    std::memcpy(payload.data() + sizeof(min), &max, sizeof(max));
    return payload;
}

/**
 * @brief Encode a uint16_t as a 2-byte host-order payload.
 */
static inline std::vector<uint8_t> bft_u16_payload(uint16_t val)
{
    std::vector<uint8_t> payload(sizeof(val));
    std::memcpy(payload.data(), &val, sizeof(val));
    return payload;
}

/**
 * @brief Encode a uint32_t as a 4-byte host-order payload.
 */
static inline std::vector<uint8_t> bft_u32_payload(uint32_t val)
{
    std::vector<uint8_t> payload(sizeof(val));
    std::memcpy(payload.data(), &val, sizeof(val));
    return payload;
}

/**
 * @brief Encode a uint32_t range [min, max] as an 8-byte host-order payload.
 *
 * Both bounds are consecutive uint32_t values in host byte order, as
 * expected by BF_MATCHER_RANGE for 32-bit matchers.
 */
static inline std::vector<uint8_t> bft_u32_range(uint32_t min, uint32_t max)
{
    std::vector<uint8_t> payload(sizeof(min) * 2);
    std::memcpy(payload.data(), &min, sizeof(min));
    std::memcpy(payload.data() + sizeof(min), &max, sizeof(max));
    return payload;
}

/**
 * @brief Encode a float as a 4-byte payload.
 */
static inline std::vector<uint8_t> bft_float_payload(float val)
{
    std::vector<uint8_t> payload(sizeof(val));
    std::memcpy(payload.data(), &val, sizeof(val));
    return payload;
}

/**
 * @brief Convert an IPv6 address string to a 16-byte payload.
 */
static inline std::vector<uint8_t> bft_ipv6_addr(const char *str)
{
    struct in6_addr in6;

    if (inet_pton(AF_INET6, str, &in6) != 1)
        throw std::invalid_argument(str);
    auto *ptr = reinterpret_cast<uint8_t *>(&in6);
    return {ptr, ptr + sizeof(in6)};
}

/**
 * @brief Build a bf_ip4_lpm_key payload for IPv4 subnet matchers.
 *
 * @param prefixlen Prefix length (0–32).
 * @param oct0,oct1,oct2,oct3 Network address octets in presentation order.
 */
static inline std::vector<uint8_t> bft_ip4_lpm_key(uint32_t prefixlen,
                                                   uint8_t oct0, uint8_t oct1,
                                                   uint8_t oct2, uint8_t oct3)
{
    struct bf_ip4_lpm_key key = {};
    key.prefixlen = prefixlen;
    std::array<uint8_t, 4> addr = {oct0, oct1, oct2, oct3};
    std::memcpy(&key.data, addr.data(), addr.size());
    auto *ptr = reinterpret_cast<uint8_t *>(&key);
    return {ptr, ptr + sizeof(key)};
}

/**
 * @brief Build a bf_ip6_lpm_key payload for IPv6 subnet matchers.
 *
 * @param prefixlen Prefix length (0–128).
 * @param net Network address as a colon-hex string.
 */
static inline std::vector<uint8_t> bft_ip6_lpm_key(uint32_t prefixlen,
                                                   const char *net)
{
    struct bf_ip6_lpm_key key = {};
    key.prefixlen = prefixlen;
    inet_pton(AF_INET6, net, key.data);
    auto *ptr = reinterpret_cast<uint8_t *>(&key);
    return {ptr, ptr + sizeof(key)};
}

class MatcherTest
{
private:
    std::string _name;
    enum bf_matcher_type _type;
    enum bf_hook _hook;
    enum bf_matcher_op _op;
    void (*_callback)(void **state);

    void genName()
    {
        _name = std::string(bf_matcher_type_to_str(_type)) + "." +
                bf_matcher_op_to_str(_op) + "[" + bf_hook_to_str(_hook) + "]";
    }

public:
    MatcherTest(enum bf_matcher_type type, enum bf_matcher_op op,
                void (*callback)(void **state),
                enum bf_hook hook = _BF_HOOK_MAX):
        _type {type},
        _hook {hook},
        _op {op},
        _callback {callback}
    {
        genName();
    }

    virtual ~MatcherTest() = default;

    [[nodiscard]] enum bf_hook hook() const
    {
        return _hook;
    }

    [[nodiscard]] enum bf_matcher_op op() const
    {
        return _op;
    }

    [[nodiscard]] void (*callback() const)(void **state)
    {
        return _callback;
    }

    [[nodiscard]] int verdictAccept() const
    {
        return bft_hook_accept(_hook);
    }

    [[nodiscard]] int verdictDrop() const
    {
        return bft_hook_drop(_hook);
    }

    [[nodiscard]] const std::string &name() const
    {
        return _name;
    }

    void setHook(enum bf_hook hook)
    {
        _hook = hook;
        genName();
    }

    void print() const
    {
        std::cout << _name << "\n";
    }
};

class MatcherTestsSuite
{
private:
    enum bf_matcher_type _type;
    const struct bf_matcher_meta *_meta;
    std::set<std::pair<enum bf_hook, enum bf_matcher_op>> _check;
    std::vector<MatcherTest> _tests;

public:
    MatcherTestsSuite(enum bf_matcher_type type):
        _type {type},
        _meta {bf_matcher_get_meta(type)}
    {
        assert_non_null(_meta);

        for (auto hook = static_cast<bf_hook>(0); hook < _BF_HOOK_MAX;
             hook = static_cast<bf_hook>(hook + 1)) {
            if ((_meta->unsupported_hooks & BF_FLAG(hook)) != 0U)
                continue;

            // CGROUP_SOCK_ADDR programs don't support BPF_PROG_TEST_RUN
            if (bf_hook_to_flavor(hook) == BF_FLAVOR_CGROUP_SOCK_ADDR)
                continue;

            for (auto op = static_cast<enum bf_matcher_op>(0);
                 op < _BF_MATCHER_OP_MAX;
                 op = static_cast<bf_matcher_op>(op + 1)) {
                if (_meta->ops[op].parse == nullptr)
                    continue;

                _check.insert({hook, op});
            }
        }
    }

    MatcherTestsSuite &operator<<(MatcherTest &&test)
    {
        std::vector<std::pair<enum bf_hook, enum bf_matcher_op>> new_tests;

        // bf_hook_to_flavor() doesn't allow invalid hooks.
        if (test.hook() != _BF_HOOK_MAX &&
            bf_hook_to_flavor(test.hook()) == BF_FLAVOR_CGROUP_SOCK_ADDR) {
            bf_warn(
                "BF_FLAVOR_CGROUP_SOCK_ADDR hooks are not supported by MatcherTestsSuite, ignoring");
            return *this;
        }

        std::ranges::copy_if(_check, std::back_inserter(new_tests),
                             [&test](const auto &pair) {
                                 return pair.second == test.op() &&
                                        (test.hook() == _BF_HOOK_MAX ||
                                         test.hook() == pair.first);
                             });

        for (const auto &pair: new_tests) {
            auto actual_test = test;

            actual_test.setHook(pair.first);

            _tests.push_back(std::move(actual_test));
            _check.erase(pair);
        }

        return *this;
    }

    /**
     * @brief cmocka test verifying all supported (hook, op) pairs have a
     * registered test. Receives a pointer to the residual @c _check set as
     * state; fails if the set is non-empty, listing each uncovered pair.
     */
    static void _coverage_check(void **state)
    {
        using CheckSet = std::set<std::pair<enum bf_hook, enum bf_matcher_op>>;
        const auto *check = static_cast<const CheckSet *>(*state);

        for (const auto &[hook, op]: *check) {
            print_error("missing e2e.matchers test: %s for '%s'\n",
                        bf_hook_to_str(hook), bf_matcher_op_to_str(op));
        }

        assert_true(check->empty());
    }

    int run()
    {
        std::vector<CMUnitTest> tests;
        tests.reserve(_tests.size() + 1);

        tests.push_back(
            CMUnitTest {.name = "coverage",
                        .test_func = _coverage_check,
                        .setup_func = nullptr,
                        .teardown_func = nullptr,
                        .initial_state = static_cast<void *>(&_check)});

        for (auto &test: _tests) {
            tests.push_back(
                CMUnitTest {.name = test.name().c_str(),
                            .test_func = test.callback(),
                            .setup_func = bft_matcher_test_setup,
                            .teardown_func = bft_matcher_test_teardown,
                            .initial_state = static_cast<void *>(&test)});
        }

        return _cmocka_run_group_tests(bf_matcher_type_to_str(_type),
                                       tests.data(), tests.size(),
                                       bft_e2e_setup, bft_e2e_teardown);
    }
};
