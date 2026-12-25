/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include <arpa/inet.h>

#include <bpfilter/flavor.h>
#include <bpfilter/helper.h>
#include <bpfilter/hook.h>
#include <bpfilter/matcher.h>
#include <bpfilter/set.h>

#include "bpfilter/dump.h"
#include "bpfilter/pack.h"
#include "bpfilter/runtime.h"
#include "fake.h"
#include "test.h"

static void new_and_free(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    uint8_t payload[] = {1, 2, 3, 4};

    (void)state;

    // Create matcher with payload
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_IP4_SADDR, BF_MATCHER_EQ,
                             payload, sizeof(payload), false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_get_type(matcher), BF_MATCHER_IP4_SADDR);
    assert_int_equal(bf_matcher_get_op(matcher), BF_MATCHER_EQ);
    assert_int_equal(bf_matcher_payload_len(matcher), sizeof(payload));
    bf_matcher_free(&matcher);
    assert_null(matcher);

    // Create matcher with small payload
    uint8_t proto = 6; // TCP
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_IP4_PROTO, BF_MATCHER_EQ,
                             &proto, sizeof(proto), false));
    assert_non_null(matcher);
}

static void set_pointer_round_trip(void **state)
{
    enum bf_matcher_type key[] = {BF_MATCHER_IP4_SADDR};

    const char *names[] = {"blocked", "allowed"};

    (void)state;

    for (size_t i = 0; i < ARRAY_SIZE(names); ++i) {
        _clean_bf_hashset_ bf_hashset sets = bf_set_hashset_default();
        _free_bf_set_ struct bf_set *set = NULL;
        _free_bf_matcher_ struct bf_matcher *matcher = NULL;
        _free_bf_matcher_ struct bf_matcher *restored = NULL;
        _free_bf_wpack_ bf_wpack_t *wpack = NULL;
        _free_bf_rpack_ bf_rpack_t *rpack = NULL;
        _cleanup_free_ char *name = NULL;
        _cleanup_free_ char *serialized_name = NULL;
        const void *data;
        size_t data_len;

        assert_ok(bf_set_new(&set, names[i], key, ARRAY_SIZE(key)));
        assert_non_null(name = strdup(set->name));
        assert_ok(bf_matcher_new_for_named_set(&matcher, set, true));
        assert_ok(bf_hashset_add(&sets, (void **)&set));

        assert_ok(bf_wpack_new(&wpack));
        assert_ok(bf_matcher_pack(matcher, wpack));
        assert_ok(bf_wpack_get_data(wpack, &data, &data_len));
        assert_ok(bf_rpack_new(&rpack, data, data_len));
        assert_ok(
            bf_rpack_kv_str(bf_rpack_root(rpack), "payload", &serialized_name));
        assert_string_equal(serialized_name, name);
        assert_err(
            bf_matcher_new_from_pack(&restored, bf_rpack_root(rpack), NULL));
        assert_null(restored);
        assert_ok(
            bf_matcher_new_from_pack(&restored, bf_rpack_root(rpack), &sets));
        assert_true(bft_matcher_equal(matcher, restored));
        bf_matcher_free(&matcher);
        bf_matcher_free(&restored);
        assert_ok(bf_set_add_elem_raw(
            bf_hashset_get(&sets, &(struct bf_set) {.name = name}),
            "192.0.2.1"));
    }
}

static void anonymous_set_copy_and_round_trip(void **state)
{
    _free_bf_matcher_ struct bf_matcher *source = NULL;
    _free_bf_matcher_ struct bf_matcher *expected = NULL;
    _free_bf_matcher_ struct bf_matcher *copy = NULL;
    _free_bf_matcher_ struct bf_matcher *restored = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    const enum bf_matcher_type key[] = {BF_MATCHER_IP4_SADDR};
    uint32_t addresses[] = {htonl(0xc0000201), htonl(0xc0000202)};
    const void *elements[] = {&addresses[0], &addresses[1], &addresses[0]};
    const void *data;
    size_t data_len;

    (void)state;

    assert_ok(bf_matcher_new_for_anon_set(
        &source, key, ARRAY_SIZE(key), elements, ARRAY_SIZE(elements), true));
    addresses[0] = 0;
    addresses[1] = 0;
    assert_ok(bf_matcher_new_for_anon_set_from_raw(
        &expected, "(ip4.saddr)", "{192.0.2.1; 192.0.2.2}", true));
    assert_true(bft_matcher_equal(source, expected));

    assert_ok(bf_matcher_new_from_copy(&copy, source));
    bf_matcher_free(&source);
    assert_true(bft_matcher_equal(copy, expected));

    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(copy, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));
    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(bf_matcher_new_from_pack(&restored, bf_rpack_root(rpack), NULL));
    bf_matcher_free(&copy);
    assert_true(bft_matcher_equal(restored, expected));
}

static void anonymous_set_failures_preserve_destination(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    const enum bf_matcher_type key[] = {BF_MATCHER_IP4_SADDR};
    uint32_t address = htonl(0xc0000201);
    const void *elements[] = {&address, NULL};
    struct bf_matcher *original;

    (void)state;

    assert_ok(bf_matcher_new_for_anon_set_from_raw(&matcher, "(ip4.saddr)",
                                                   "{192.0.2.1}", false));
    original = matcher;
    assert_err(bf_matcher_new_for_anon_set(&matcher, key, 0, NULL, 0, false));
    assert_ptr_equal(matcher, original);
    assert_err(bf_matcher_new_for_anon_set(&matcher, key, ARRAY_SIZE(key), NULL,
                                           1, false));
    assert_ptr_equal(matcher, original);
    assert_err(bf_matcher_new_for_anon_set(
        &matcher, key, ARRAY_SIZE(key), elements, ARRAY_SIZE(elements), false));
    assert_ptr_equal(matcher, original);
    assert_err(bf_matcher_new_for_anon_set_from_raw(
        &matcher, "(ip4.saddr)", "{192.0.2.1; invalid}", false));
    assert_ptr_equal(matcher, original);
    assert_err(bf_matcher_new_for_anon_set_from_raw(&matcher, "(invalid)", "{}",
                                                    false));
    assert_ptr_equal(matcher, original);
}

static void anonymous_set_empty(void **state)
{
    _free_bf_matcher_ struct bf_matcher *typed = NULL;
    _free_bf_matcher_ struct bf_matcher *raw = NULL;
    const enum bf_matcher_type key[] = {BF_MATCHER_TCP_DPORT};

    (void)state;

    assert_ok(bf_matcher_new_for_anon_set(&typed, key, ARRAY_SIZE(key), NULL, 0,
                                          false));
    assert_ok(
        bf_matcher_new_for_anon_set_from_raw(&raw, "(tcp.dport)", "{}", false));
    assert_true(bft_matcher_equal(typed, raw));
}

static void anonymous_set_pointer_rejected(void **state)
{
    _free_bf_set_ struct bf_set *set = NULL;
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    assert_ok(bf_set_new_from_raw(&set, NULL, "(ip4.saddr)", "{192.0.2.1}"));
    assert_int_equal(bf_matcher_new(&matcher, BF_MATCHER_SET, BF_MATCHER_IN,
                                    set, sizeof(*set), false),
                     -EINVAL);
    assert_null(matcher);
    assert_ok(bf_set_add_elem_raw(set, "192.0.2.2"));
}

static void set_invalid_input(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    struct bf_set set = {};
    uint32_t index = 0;

    (void)state;

    assert_err(bf_matcher_new(&matcher, BF_MATCHER_SET, BF_MATCHER_IN, &index,
                              sizeof(index), false));
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_SET, BF_MATCHER_IN, NULL, 0,
                              false));
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_SET, BF_MATCHER_IN, &set,
                              sizeof(set), false));
    set.name = "";
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_SET, BF_MATCHER_IN, &set,
                              sizeof(set), false));
    set.name = "blocked";
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_SET, BF_MATCHER_IN, &set,
                              sizeof(set), false));
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_SET, BF_MATCHER_EQ, &set,
                              sizeof(set), false));
    assert_null(matcher);
}

static void named_set_failures_preserve_destination(void **state)
{
    _free_bf_set_ struct bf_set *set = NULL;
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    struct bf_set invalid = {.name = "invalid.name"};
    struct bf_matcher *original;

    (void)state;

    assert_ok(bf_set_new_from_raw(&set, NULL, "(ip4.saddr)", "{192.0.2.1}"));
    assert_ok(bf_matcher_new_for_anon_set_from_raw(&matcher, "(tcp.dport)",
                                                   "{80}", false));
    original = matcher;
    assert_int_equal(bf_matcher_new_for_named_set(&matcher, NULL, false),
                     -EINVAL);
    assert_ptr_equal(matcher, original);
    assert_int_equal(bf_matcher_new_for_named_set(&matcher, set, false),
                     -EINVAL);
    assert_ptr_equal(matcher, original);
    assert_int_equal(bf_matcher_new_for_named_set(&matcher, &invalid, false),
                     -EINVAL);
    assert_ptr_equal(matcher, original);
    assert_ok(bf_set_add_elem_raw(set, "192.0.2.2"));
}

static void set_binary_payload_rejected(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    uint32_t index = 0;
    const void *data;
    size_t data_len;

    (void)state;

    assert_ok(bf_wpack_new(&wpack));
    bf_wpack_kv_enum(wpack, "type", BF_MATCHER_SET);
    bf_wpack_kv_enum(wpack, "op", BF_MATCHER_IN);
    bf_wpack_kv_bin(wpack, "payload", &index, sizeof(index));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));
    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_err(bf_matcher_new_from_pack(&matcher, bf_rpack_root(rpack), NULL));
    assert_null(matcher);
}

static void new_with_payload(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    uint32_t addr = htonl(0x01020304); // 1.2.3.4

    (void)state;

    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_IP4_DADDR, BF_MATCHER_EQ,
                             &addr, sizeof(addr), false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_payload_len(matcher), sizeof(addr));
    assert_int_equal(*(uint32_t *)bf_matcher_payload(matcher), addr);
}

static void getters(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    uint8_t payload[] = {1, 2, 3, 4, 5, 6, 7, 8};

    (void)state;

    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                             payload, sizeof(payload), false));

    // Test all getters
    assert_int_equal(bf_matcher_get_type(matcher), BF_MATCHER_TCP_DPORT);
    assert_int_equal(bf_matcher_get_op(matcher), BF_MATCHER_EQ);
    assert_int_equal(bf_matcher_payload_len(matcher), sizeof(payload));
    assert_non_null(bf_matcher_payload(matcher));
    assert_true(bf_matcher_len(matcher) > 0);
    assert_false(bf_matcher_get_negate(matcher));

    // Verify payload content
    const uint8_t *p = bf_matcher_payload(matcher);
    for (size_t i = 0; i < sizeof(payload); ++i)
        assert_int_equal(p[i], payload[i]);

    bf_matcher_free(&matcher);

    // Test negate=true at construction
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                             payload, sizeof(payload), true));
    assert_true(bf_matcher_get_negate(matcher));
}

static void copy_payload_survives_source_free(void **state)
{
    _free_bf_set_ struct bf_set *set = NULL;
    _free_bf_matcher_ struct bf_matcher *source = NULL;
    _free_bf_matcher_ struct bf_matcher *copy = NULL;
    const uint8_t address[] = {192, 0, 2, 1};

    (void)state;

    assert_ok(bf_matcher_new(&source, BF_MATCHER_IP4_SADDR, BF_MATCHER_EQ,
                             address, sizeof(address), true));
    assert_ok(bf_matcher_new_from_copy(&copy, source));
    bf_matcher_free(&source);

    assert_memory_equal(bf_matcher_payload(copy), address, sizeof(address));
    assert_true(bf_matcher_get_negate(copy));
    bf_matcher_free(&copy);

    assert_ok(bf_set_new_from_raw(&set, "addresses", "(ip4.saddr)", "{}"));
    assert_ok(bf_matcher_new_for_named_set(&source, set, true));
    assert_ok(bf_matcher_new_from_copy(&copy, source));
    assert_true(bft_matcher_equal(source, copy));
    bf_matcher_free(&source);

    assert_ok(bf_set_add_elem_raw(set, "192.0.2.1"));
    assert_ok(bf_matcher_new_for_named_set(&source, set, true));
    assert_true(bft_matcher_equal(source, copy));
    assert_true(bf_matcher_get_negate(copy));
}

static void copy_preserves_empty_payload(void **state)
{
    _free_bf_matcher_ struct bf_matcher *source = NULL;
    _free_bf_matcher_ struct bf_matcher *copy = NULL;

    (void)state;

    assert_ok(bf_matcher_new(&source, BF_MATCHER_IP4_SADDR, BF_MATCHER_EQ, NULL,
                             0, false));
    assert_ok(bf_matcher_new_from_copy(&copy, source));

    assert_true(bft_matcher_equal(source, copy));
    assert_int_equal(bf_matcher_payload_len(copy), 0);
}

static void pack_and_unpack(void **state)
{
    _free_bf_matcher_ struct bf_matcher *source = NULL;
    _free_bf_matcher_ struct bf_matcher *destination = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    const void *data;
    size_t data_len;
    uint16_t port = htons(80);

    (void)state;

    // Create and pack source matcher
    assert_ok(bf_matcher_new(&source, BF_MATCHER_TCP_SPORT, BF_MATCHER_EQ,
                             &port, sizeof(port), false));
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(source, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    // Unpack into destination
    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(
        bf_matcher_new_from_pack(&destination, bf_rpack_root(rpack), NULL));

    // Verify they're equal
    assert_true(bft_matcher_equal(source, destination));
}

static void pack_and_unpack_small_payload(void **state)
{
    _free_bf_matcher_ struct bf_matcher *source = NULL;
    _free_bf_matcher_ struct bf_matcher *destination = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    const void *data;
    size_t data_len;
    uint8_t proto = 6; // TCP

    (void)state;

    // Create matcher with small payload
    assert_ok(bf_matcher_new(&source, BF_MATCHER_IP4_PROTO, BF_MATCHER_EQ,
                             &proto, sizeof(proto), false));
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(source, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    // Unpack
    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(
        bf_matcher_new_from_pack(&destination, bf_rpack_root(rpack), NULL));

    assert_true(bft_matcher_equal(source, destination));
}

static void pack_and_unpack_with_negate(void **state)
{
    _free_bf_matcher_ struct bf_matcher *source = NULL;
    _free_bf_matcher_ struct bf_matcher *destination = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    const void *data;
    size_t data_len;
    uint16_t port = htons(80);

    (void)state;

    // Create source matcher with negate=true
    assert_ok(bf_matcher_new(&source, BF_MATCHER_TCP_SPORT, BF_MATCHER_EQ,
                             &port, sizeof(port), true));
    assert_true(bf_matcher_get_negate(source));

    // Pack and unpack
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(source, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(
        bf_matcher_new_from_pack(&destination, bf_rpack_root(rpack), NULL));

    // Verify negate round-trips correctly
    assert_true(bf_matcher_get_negate(destination));
    assert_true(bft_matcher_equal(source, destination));
}

static void unpack_without_negate_defaults_false(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    const void *data;
    size_t data_len;
    uint16_t port = htons(80);

    (void)state;

    assert_ok(bf_wpack_new(&wpack));
    bf_wpack_kv_int(wpack, "type", BF_MATCHER_TCP_SPORT);
    bf_wpack_kv_int(wpack, "op", BF_MATCHER_EQ);
    bf_wpack_kv_bin(wpack, "payload", &port, sizeof(port));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(bf_matcher_new_from_pack(&matcher, bf_rpack_root(rpack), NULL));

    assert_int_equal(bf_matcher_get_type(matcher), BF_MATCHER_TCP_SPORT);
    assert_int_equal(bf_matcher_get_op(matcher), BF_MATCHER_EQ);
    assert_false(bf_matcher_get_negate(matcher));
    assert_int_equal(bf_matcher_payload_len(matcher), sizeof(port));
    assert_memory_equal(bf_matcher_payload(matcher), &port, sizeof(port));
}

static void unpack_invalid_payload(void **state)
{
    struct bf_ip4_lpm_key ip4_net = {.prefixlen = 33};
    struct bf_ip6_lpm_key ip6_net = {.prefixlen = 129};
    uint8_t addr[4] = {};
    const struct
    {
        enum bf_matcher_type type;
        enum bf_matcher_op op;
        const void *payload;
        size_t payload_len;
    } cases[] = {
        {BF_MATCHER_IP6_SADDR, BF_MATCHER_EQ, addr, sizeof(uint32_t)},
        {BF_MATCHER_IP4_SADDR, BF_MATCHER_RANGE, addr, sizeof(uint32_t)},
        {BF_MATCHER_IP4_SNET, BF_MATCHER_EQ, &ip4_net, sizeof(ip4_net)},
        {BF_MATCHER_IP4_DNET, BF_MATCHER_IN, &ip4_net, sizeof(ip4_net)},
        {BF_MATCHER_IP6_SNET, BF_MATCHER_EQ, &ip6_net, sizeof(ip6_net)},
        {BF_MATCHER_IP6_DNET, BF_MATCHER_IN, &ip6_net, sizeof(ip6_net)},
    };

    (void)state;

    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        _free_bf_matcher_ struct bf_matcher *matcher = NULL;
        _free_bf_wpack_ bf_wpack_t *wpack = NULL;
        _free_bf_rpack_ bf_rpack_t *rpack = NULL;
        const void *data;
        size_t data_len;

        assert_ok(bf_wpack_new(&wpack));
        bf_wpack_kv_int(wpack, "type", cases[i].type);
        bf_wpack_kv_int(wpack, "op", cases[i].op);
        bf_wpack_kv_bin(wpack, "payload", cases[i].payload,
                        cases[i].payload_len);
        assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

        assert_ok(bf_rpack_new(&rpack, data, data_len));
        assert_err(
            bf_matcher_new_from_pack(&matcher, bf_rpack_root(rpack), NULL));
        assert_null(matcher);
    }
}

static void unpack_meta_l4_proto(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    uint8_t proto = IPPROTO_TCP;
    const void *data;
    size_t data_len;

    (void)state;

    assert_ok(bf_wpack_new(&wpack));
    bf_wpack_kv_int(wpack, "type", BF_MATCHER_META_L4_PROTO);
    bf_wpack_kv_int(wpack, "op", BF_MATCHER_EQ);
    bf_wpack_kv_bin(wpack, "payload", &proto, sizeof(proto));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(bf_matcher_new_from_pack(&matcher, bf_rpack_root(rpack), NULL));
}

static void dump(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    uint8_t payload[] = {0xaa, 0xbb, 0xcc, 0xdd};
    prefix_t prefix = {};

    (void)state;

    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_IP4_SADDR, BF_MATCHER_EQ,
                             payload, sizeof(payload), false));
    bf_matcher_dump(matcher, &prefix);
}

static void dump_small_payload(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};
    uint8_t proto = 17; // UDP

    (void)state;

    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_IP4_PROTO, BF_MATCHER_EQ,
                             &proto, sizeof(proto), false));
    bf_matcher_dump(matcher, &prefix);
}

static void dump_ipv4_addr(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test dumping IPv4 address matcher (tests _bf_print_ipv4_addr)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DADDR,
                                      BF_MATCHER_EQ, "10.0.0.1", false));
    bf_matcher_dump(matcher, &prefix);
}

static void dump_ipv6_addr(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test dumping IPv6 address matcher (tests _bf_print_ipv6_addr)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_SADDR,
                                      BF_MATCHER_EQ, "2001:db8::1", false));
    bf_matcher_dump(matcher, &prefix);
}

static void dump_port(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test dumping port matcher (tests _bf_print_port)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_DPORT,
                                      BF_MATCHER_EQ, "443", false));
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_UDP_SPORT,
                                      BF_MATCHER_EQ, "53", false));
    bf_matcher_dump(matcher, &prefix);
}

static void dump_l4_proto(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test dumping L4 protocol matcher (tests _bf_print_l4_proto)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_EQ, "tcp", false));
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_EQ, "icmp", false));
    bf_matcher_dump(matcher, &prefix);
}

static void dump_tcp_flags(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};
    uint8_t flags = (1 << BF_TCP_SYN) | (1 << BF_TCP_ACK);

    (void)state;

    // Test dumping TCP flags matcher (tests _bf_print_tcp_flags)
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_TCP_FLAGS, BF_MATCHER_ANY,
                             &flags, sizeof(flags), false));
    bf_matcher_dump(matcher, &prefix);
}

static void dump_icmp_type(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test dumping ICMP type matcher (tests _bf_print_icmp_type)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_TYPE,
                                      BF_MATCHER_EQ, "echo-request", false));
    bf_matcher_dump(matcher, &prefix);
}

static void dump_various_ops(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test different operators
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_DPORT,
                                      BF_MATCHER_RANGE, "80-443", false));
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_IN, "udp", false));
    bf_matcher_dump(matcher, &prefix);
}

static void matcher_type_to_str(void **state)
{
    (void)state;

    // Test all valid matcher types
    for (enum bf_matcher_type type = 0; type < _BF_MATCHER_TYPE_MAX; ++type) {
        const char *str = bf_matcher_type_to_str(type);
        assert_non_null(str);
    }
}

static void matcher_type_from_str(void **state)
{
    enum bf_matcher_type type;

    (void)state;

    // Test round-trip conversion for all types
    for (enum bf_matcher_type t = 0; t < _BF_MATCHER_TYPE_MAX; ++t) {
        const char *str = bf_matcher_type_to_str(t);
        assert_ok(bf_matcher_type_from_str(str, &type));
        assert_int_equal(type, t);
    }

    // Test invalid strings
    assert_err(bf_matcher_type_from_str("invalid", &type));
    assert_err(bf_matcher_type_from_str("", &type));
    assert_err(bf_matcher_type_from_str("BF_MATCHER_INVALID", &type));
}

static void matcher_op_to_str(void **state)
{
    (void)state;

    // Test all valid matcher operators
    for (enum bf_matcher_op op = 0; op < _BF_MATCHER_OP_MAX; ++op) {
        const char *str = bf_matcher_op_to_str(op);
        assert_non_null(str);
    }
}

static void matcher_op_from_str(void **state)
{
    enum bf_matcher_op op;

    (void)state;

    // Test round-trip conversion for all operators
    for (enum bf_matcher_op o = 0; o < _BF_MATCHER_OP_MAX; ++o) {
        const char *str = bf_matcher_op_to_str(o);
        assert_ok(bf_matcher_op_from_str(str, &op));
        assert_int_equal(op, o);
    }

    // Test invalid strings
    assert_err(bf_matcher_op_from_str("invalid", &op));
    assert_err(bf_matcher_op_from_str("", &op));
    assert_err(bf_matcher_op_from_str("BF_MATCHER_INVALID", &op));
}

static void tcp_flag_conversions(void **state)
{
    enum bf_tcp_flag flag;

    (void)state;

    // Test round-trip for all TCP flags
    for (enum bf_tcp_flag f = 0; f < _BF_TCP_MAX; ++f) {
        const char *str = bf_tcp_flag_to_str(f);
        assert_non_null(str);
        assert_ok(bf_tcp_flag_from_str(str, &flag));
        assert_int_equal(flag, f);
    }

    // Test invalid strings
    assert_err(bf_tcp_flag_from_str("invalid", &flag));
    assert_err(bf_tcp_flag_from_str("", &flag));
}

static void ethertype_conversions(void **state)
{
    uint16_t ethertype;

    (void)state;

    // Test supported ethertypes (only IPv4 and IPv6 are supported)
    assert_non_null(bf_ethertype_to_str(0x0800)); // IPv4
    assert_non_null(bf_ethertype_to_str(0x86DD)); // IPv6

    // Test from string
    assert_ok(bf_ethertype_from_str("ipv4", &ethertype));
    assert_int_equal(ethertype, 0x0800);

    assert_ok(bf_ethertype_from_str("ipv6", &ethertype));
    assert_int_equal(ethertype, 0x86DD);

    // Test invalid
    assert_err(bf_ethertype_from_str("invalid", &ethertype));
}

static void ipproto_conversions(void **state)
{
    uint8_t ipproto;

    (void)state;

    // Test some common IP protocols
    assert_non_null(bf_ipproto_to_str(6)); // TCP
    assert_non_null(bf_ipproto_to_str(17)); // UDP
    assert_non_null(bf_ipproto_to_str(1)); // ICMP
    assert_string_equal(bf_ipproto_to_str(47), "gre");

    // Test from string
    assert_ok(bf_ipproto_from_str("tcp", &ipproto));
    assert_int_equal(ipproto, 6);

    assert_ok(bf_ipproto_from_str("udp", &ipproto));
    assert_int_equal(ipproto, 17);

    assert_ok(bf_ipproto_from_str("gre", &ipproto));
    assert_int_equal(ipproto, 47);

    // Test invalid
    assert_err(bf_ipproto_from_str("invalid", &ipproto));
}

static void dscp_class_conversions(void **state)
{
    uint8_t dscp;

    (void)state;

    // Test to_str for known classes
    assert_string_equal(bf_dscp_class_to_str(0), "cs0");
    assert_string_equal(bf_dscp_class_to_str(46), "ef");

    // Test to_str for values without a named class
    assert_null(bf_dscp_class_to_str(63));
    assert_null(bf_dscp_class_to_str(64));

    // Test from_str
    assert_ok(bf_dscp_class_from_str("ef", &dscp));
    assert_int_equal(dscp, 46);

    assert_ok(bf_dscp_class_from_str("af21", &dscp));
    assert_int_equal(dscp, 18);

    // Test BE alias and case insensitivity
    assert_ok(bf_dscp_class_from_str("BE", &dscp));
    assert_int_equal(dscp, 0);

    assert_ok(bf_dscp_class_from_str("Af11", &dscp));
    assert_int_equal(dscp, 10);

    assert_ok(bf_dscp_class_from_str("VOICE-ADMIT", &dscp));
    assert_int_equal(dscp, 44);

    // Test invalid
    assert_err(bf_dscp_class_from_str("cs8", &dscp));
    assert_err(bf_dscp_class_from_str("af14", &dscp));
    assert_err(bf_dscp_class_from_str("invalid", &dscp));
}

static void icmp_type_conversions(void **state)
{
    uint8_t type;

    (void)state;

    // Test some ICMP types
    assert_non_null(bf_icmp_type_to_str(0)); // Echo Reply
    assert_non_null(bf_icmp_type_to_str(8)); // Echo Request

    // Test from string
    assert_ok(bf_icmp_type_from_str("echo-reply", &type));
    assert_int_equal(type, 0);

    assert_ok(bf_icmp_type_from_str("echo-request", &type));
    assert_int_equal(type, 8);

    // Test invalid
    assert_err(bf_icmp_type_from_str("invalid", &type));
}

static void icmpv6_type_conversions(void **state)
{
    uint8_t type;

    (void)state;

    // Test some ICMPv6 types
    assert_non_null(bf_icmpv6_type_to_str(128)); // Echo Request
    assert_non_null(bf_icmpv6_type_to_str(129)); // Echo Reply

    // Test from string
    assert_ok(bf_icmpv6_type_from_str("echo-request", &type));
    assert_int_equal(type, 128);

    assert_ok(bf_icmpv6_type_from_str("echo-reply", &type));
    assert_int_equal(type, 129);

    // Test invalid
    assert_err(bf_icmpv6_type_from_str("invalid", &type));
}

static void get_meta(void **state)
{
    (void)state;

    // Test getting meta for various matcher types
    const struct bf_matcher_meta *meta;

    meta = bf_matcher_get_meta(BF_MATCHER_IP4_SADDR);
    assert_non_null(meta);

    meta = bf_matcher_get_meta(BF_MATCHER_TCP_DPORT);
    assert_non_null(meta);

    meta = bf_matcher_get_meta(BF_MATCHER_IP6_DADDR);
    assert_non_null(meta);

    // Just verify the function doesn't crash for all types
    // (not all types have meta defined, so some may return NULL)
    for (enum bf_matcher_type type = 0; type < _BF_MATCHER_TYPE_MAX; ++type)
        bf_matcher_get_meta(type);
}

static void get_ops(void **state)
{
    (void)state;

    // Test getting ops for various (type, op) combinations
    const struct bf_matcher_ops *ops;

    ops = bf_matcher_get_ops(BF_MATCHER_IP4_SADDR, BF_MATCHER_EQ);
    assert_non_null(ops);

    ops = bf_matcher_get_ops(BF_MATCHER_TCP_DPORT, BF_MATCHER_RANGE);
    assert_non_null(ops);

    ops = bf_matcher_get_ops(BF_MATCHER_META_SPORT, BF_MATCHER_IN);
    assert_non_null(ops);

    ops = bf_matcher_get_ops(BF_MATCHER_META_DPORT, BF_MATCHER_IN);
    assert_non_null(ops);

    // Not all combinations are valid, so some may return NULL
    // Just verify the function doesn't crash
    for (enum bf_matcher_type type = 0; type < _BF_MATCHER_TYPE_MAX; ++type) {
        for (enum bf_matcher_op op = 0; op < _BF_MATCHER_OP_MAX; ++op)
            bf_matcher_get_ops(type, op);
    }
}

static void meta_iface(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test with numeric interface index
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_IFACE,
                                      BF_MATCHER_EQ, "1", false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_get_type(matcher), BF_MATCHER_META_IFACE);
    assert_int_equal(bf_matcher_get_op(matcher), BF_MATCHER_EQ);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with interface index as string
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_IFACE,
                                      BF_MATCHER_EQ, "42", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void meta_iface_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test with invalid interface index (negative)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_IFACE,
                                       BF_MATCHER_EQ, "-1", false));

    // Test with invalid interface index (too large)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_IFACE,
                                       BF_MATCHER_EQ, "999999999999", false));

    // Test with invalid string
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_IFACE,
                                       BF_MATCHER_EQ, "invalid_iface_name",
                                       false));
}

static void meta_l3_proto(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test with IPv4 ethertype string
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_L3_PROTO,
                                      BF_MATCHER_EQ, "ipv4", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with IPv6 ethertype string
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_L3_PROTO,
                                      BF_MATCHER_EQ, "ipv6", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with decimal ethertype
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_L3_PROTO,
                                      BF_MATCHER_EQ, "2048",
                                      false)); // 0x0800 (IPv4)
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with hexadecimal ethertype
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_L3_PROTO,
                                      BF_MATCHER_EQ, "0x86DD", false)); // IPv6
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void meta_probability(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test with 0%
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "0%", false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_payload_len(matcher), sizeof(float));
    assert_true(*(float *)bf_matcher_payload(matcher) == 0.0f);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with 50%
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "50%", false));
    assert_non_null(matcher);
    assert_true(*(float *)bf_matcher_payload(matcher) == 50.0f);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with 100%
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "100%", false));
    assert_non_null(matcher);
    assert_true(*(float *)bf_matcher_payload(matcher) == 100.0f);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with floating-point value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "33.33%", false));
    assert_non_null(matcher);
    assert_true(*(float *)bf_matcher_payload(matcher) > 33.32f);
    assert_true(*(float *)bf_matcher_payload(matcher) < 33.34f);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with small floating-point value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "0.1%", false));
    assert_non_null(matcher);
    assert_true(*(float *)bf_matcher_payload(matcher) > 0.09f);
    assert_true(*(float *)bf_matcher_payload(matcher) < 0.11f);
    bf_matcher_dump(matcher, &prefix);
}

static void meta_probability_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test with value over 100%
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                       BF_MATCHER_EQ, "101%", false));

    // Test with value slightly over 100%
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                       BF_MATCHER_EQ, "100.01%", false));

    // Test without % sign
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                       BF_MATCHER_EQ, "50", false));

    // Test with negative value
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                       BF_MATCHER_EQ, "-10%", false));
}

static void meta_probability_pack_unpack(void **state)
{
    _free_bf_matcher_ struct bf_matcher *source = NULL;
    _free_bf_matcher_ struct bf_matcher *destination = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    const void *data;
    size_t data_len;

    (void)state;

    // Test pack/unpack with integer percentage
    assert_ok(bf_matcher_new_from_raw(&source, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "50%", false));
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(source, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(
        bf_matcher_new_from_pack(&destination, bf_rpack_root(rpack), NULL));

    assert_true(bft_matcher_equal(source, destination));
    bf_matcher_free(&source);
    bf_matcher_free(&destination);
    bf_wpack_free(&wpack);
    bf_rpack_free(&rpack);

    // Test pack/unpack with floating-point percentage
    assert_ok(bf_matcher_new_from_raw(&source, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "33.33%", false));
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(source, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(
        bf_matcher_new_from_pack(&destination, bf_rpack_root(rpack), NULL));

    assert_true(bft_matcher_equal(source, destination));
}

static void meta_sport_dport(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test META_SPORT with EQ
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                      BF_MATCHER_EQ, "8080", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test META_SPORT with EQ
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                      BF_MATCHER_EQ, "22", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test META_DPORT with EQ
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_DPORT,
                                      BF_MATCHER_EQ, "443", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test META_DPORT with EQ
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_DPORT,
                                      BF_MATCHER_EQ, "80", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void meta_sport_dport_range(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test META_SPORT with RANGE
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                      BF_MATCHER_RANGE, "1024-65535", false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_payload_len(matcher), 2 * sizeof(uint16_t));
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test META_DPORT with RANGE
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_DPORT,
                                      BF_MATCHER_RANGE, "8000-9000", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test single port range (min == max)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                      BF_MATCHER_RANGE, "80-80", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void meta_sport_dport_range_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test with reversed range (max < min)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                       BF_MATCHER_RANGE, "9000-8000", false));

    // Test with missing end port
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                       BF_MATCHER_RANGE, "8000-", false));

    // Test with missing start port
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                       BF_MATCHER_RANGE, "-9000", false));

    // Test with no delimiter
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                       BF_MATCHER_RANGE, "8000", false));

    // Test with invalid port number
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                       BF_MATCHER_RANGE, "1024-70000", false));
}

static void meta_mark(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test with decimal mark
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_MARK,
                                      BF_MATCHER_EQ, "42", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint32_t *)bf_matcher_payload(matcher), 42);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with hexadecimal mark
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_MARK,
                                      BF_MATCHER_EQ, "0x1234", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint32_t *)bf_matcher_payload(matcher), 0x1234);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with EQ operator
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_MARK,
                                      BF_MATCHER_EQ, "0", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void meta_mark_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test with negative value
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_MARK,
                                       BF_MATCHER_EQ, "-1", false));

    // Test with value too large (> UINT32_MAX)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_MARK,
                                       BF_MATCHER_EQ, "0x100000000", false));

    // Test with invalid string
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_MARK,
                                       BF_MATCHER_EQ, "not_a_number", false));
}

static void meta_pid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    const struct bf_matcher_meta *meta;
    const struct bf_matcher_ops *ops;
    prefix_t prefix = {};

    (void)state;

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                      BF_MATCHER_EQ, "1", false));
    assert_int_equal(*(uint32_t *)bf_matcher_payload(matcher), 1);
    bf_matcher_free(&matcher);

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                      BF_MATCHER_EQ, "2147483647", true));
    assert_int_equal(*(uint32_t *)bf_matcher_payload(matcher), INT32_MAX);
    assert_true(bf_matcher_get_negate(matcher));
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Set elements are parsed and printed as the EQ payload
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                      BF_MATCHER_IN, "4242", false));
    assert_int_equal(*(uint32_t *)bf_matcher_payload(matcher), 4242);
    ops = bf_matcher_get_ops(BF_MATCHER_META_PID, BF_MATCHER_IN);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));

    assert_null(bf_matcher_get_ops(BF_MATCHER_META_PID, BF_MATCHER_RANGE));

    // Set keys are built from `hdr_payload_size` bytes per component
    meta = bf_matcher_get_meta(BF_MATCHER_META_PID);
    assert_non_null(meta);
    assert_int_equal(meta->hdr_payload_size, ops->ref_payload_size);

    // Only cgroup_sock_addr hooks are supported
    assert_int_equal(meta->unsupported_hooks & ~BF_FLAGS_MASK(_BF_HOOK_MAX), 0);
    for (enum bf_hook hook = 0; hook < _BF_HOOK_MAX; ++hook) {
        assert_int_equal(!(meta->unsupported_hooks & BF_FLAG(hook)),
                         bf_hook_to_flavor(hook) == BF_FLAVOR_CGROUP_SOCK_ADDR);
    }
}

static void meta_pid_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // The kernel never assigns PID 0 to a process
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, "0", false));

    // Out of pid_t range
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, "2147483648", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, "-1", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, "99999999999999999999999",
                                       false));

    // Only plain decimal values are accepted
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, "0x10", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, "12a", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, "+12", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, " 12", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_EQ, "", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PID,
                                       BF_MATCHER_IN, "not_a_pid", false));
}

static void new_from_raw_ip4_addr(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test IPv4 address parsing
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SADDR,
                                      BF_MATCHER_EQ, "192.168.1.1", false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_get_type(matcher), BF_MATCHER_IP4_SADDR);
    assert_int_equal(bf_matcher_get_op(matcher), BF_MATCHER_EQ);
    bf_matcher_free(&matcher);

    // Test with CIDR notation (use SNET for network matching)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SNET,
                                      BF_MATCHER_IN, "10.0.0.0/8", false));
    assert_non_null(matcher);
}

static void new_from_raw_ip6_addr(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test IPv6 address parsing
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DADDR,
                                      BF_MATCHER_EQ, "::1", false));
    assert_non_null(matcher);
    bf_matcher_free(&matcher);

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DADDR,
                                      BF_MATCHER_EQ, "2001:db8::1", false));
    assert_non_null(matcher);
}

static void new_from_raw_port(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test port parsing
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_DPORT,
                                      BF_MATCHER_EQ, "80", false));
    assert_non_null(matcher);
    bf_matcher_free(&matcher);

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_UDP_SPORT,
                                      BF_MATCHER_EQ, "53", false));
    assert_non_null(matcher);
}

static void new_from_raw_proto(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test protocol parsing
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_EQ, "tcp", false));
    assert_non_null(matcher);
    bf_matcher_free(&matcher);

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_EQ, "udp", false));
    assert_non_null(matcher);
    bf_matcher_free(&matcher);

    // Test with numeric value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_EQ, "6", false));
    assert_non_null(matcher);
}

static void new_from_raw_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test invalid IPv4 address
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SADDR,
                                       BF_MATCHER_EQ, "999.999.999.999",
                                       false));

    // Test invalid port
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_DPORT,
                                       BF_MATCHER_EQ, "99999", false));

    // Test negative port, strtoul() would wrap it to 80 (-(2^64 - 80))
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_DPORT,
                                       BF_MATCHER_EQ, "-18446744073709551536",
                                       false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_DPORT,
                                       BF_MATCHER_EQ, "-80", false));

    // Test invalid protocol
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                       BF_MATCHER_EQ, "invalid_proto", false));
}

static void ipv4_network_matchers(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test IP4_SNET
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SNET,
                                      BF_MATCHER_IN, "192.168.0.0/16", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test IP4_DNET with /8
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DNET,
                                      BF_MATCHER_EQ, "10.0.0.0/8", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with /32 (single host)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SNET,
                                      BF_MATCHER_EQ, "127.0.0.1/32", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with /24
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DNET,
                                      BF_MATCHER_IN, "172.16.0.0/12", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void ipv6_network_matchers(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test IP6_SNET
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_SNET,
                                      BF_MATCHER_IN, "2001:db8::/32", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test IP6_DNET
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DNET,
                                      BF_MATCHER_EQ, "fe80::/10", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with /128 (single host)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_SNET,
                                      BF_MATCHER_EQ, "::1/128", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with abbreviated IPv6
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DNET,
                                      BF_MATCHER_IN, "ff00::/8", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void ipv4_network_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test with missing prefix length
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SNET,
                                       BF_MATCHER_IN, "192.168.0.0", false));

    // Test with invalid prefix length (> 32)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SNET,
                                       BF_MATCHER_IN, "192.168.0.0/33", false));

    // Test with invalid IP address
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DNET,
                                       BF_MATCHER_IN, "999.999.999.999/8",
                                       false));

    // Test with a prefix length truncated to 24 in 32 bits (2^32 + 24)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SNET,
                                       BF_MATCHER_EQ, "192.168.0.0/4294967320",
                                       false));

    // Test with a negative prefix length, wrapped to 24 (-(2^64 - 24))
    assert_err(
        bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DNET, BF_MATCHER_EQ,
                                "192.168.0.0/-18446744073709551592", false));
}

static void ipv6_network_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test with missing prefix length
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_SNET,
                                       BF_MATCHER_IN, "2001:db8::1", false));

    // Test with invalid prefix length (> 128)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_SNET,
                                       BF_MATCHER_IN, "2001:db8::/129", false));

    // Test with invalid IPv6 address
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DNET,
                                       BF_MATCHER_IN, "gggg::/64", false));

    // Test with a prefix length truncated to 64 in 32 bits (2^32 + 64)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_SNET,
                                       BF_MATCHER_EQ, "2001:db8::/4294967360",
                                       false));

    // Test with a negative prefix length, wrapped to 64 (-(2^64 - 64))
    assert_err(
        bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DNET, BF_MATCHER_EQ,
                                "2001:db8::/-18446744073709551552", false));
}

static void icmp_code(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test ICMP code with decimal value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                      BF_MATCHER_EQ, "0", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with different code value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                      BF_MATCHER_EQ, "3", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with hexadecimal value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                      BF_MATCHER_EQ, "0x0a", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void icmpv6_code(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test ICMPv6 code with decimal value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_CODE,
                                      BF_MATCHER_EQ, "0", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with EQ operator
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_CODE,
                                      BF_MATCHER_EQ, "1", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with hexadecimal value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_CODE,
                                      BF_MATCHER_IN, "0x05", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void ip6_dscp(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    const struct bf_matcher_ops *ops;
    prefix_t prefix = {};

    (void)state;

    // Test IPv6 DSCP with decimal value 0 (minimum)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "0", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 0);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with decimal value 63 (maximum DSCP)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "63", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 63);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with DSCP value 46 (EF - Expedited Forwarding)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "46", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 46);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with EQ operator
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "8", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with hexadecimal value (0x2e = 46)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "0x2e", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 46);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with hexadecimal value (0x3f = 63)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "0x3f", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 63);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with class name keyword
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "ef", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 46);
    bf_matcher_free(&matcher);

    // Test with BE alias (case insensitive)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "BE", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 0);
    bf_matcher_free(&matcher);

    // Test print function via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                      BF_MATCHER_EQ, "0x20", false));
    ops = bf_matcher_get_ops(BF_MATCHER_IP6_DSCP, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
}

static void ip6_dscp_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test with value > 63
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                       BF_MATCHER_EQ, "64", false));

    // Test with invalid class name
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                       BF_MATCHER_EQ, "cs8", false));

    // Test with negative value
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                       BF_MATCHER_EQ, "-1", false));

    // Test with value > 0x3f in hex
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DSCP,
                                       BF_MATCHER_EQ, "0x40", false));
}

static void icmpv6_type(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test ICMPv6 type with string name (tests _bf_parse_icmpv6_type)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_TYPE,
                                      BF_MATCHER_EQ, "echo-request", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 128);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with echo-reply
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_TYPE,
                                      BF_MATCHER_EQ, "echo-reply", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 129);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with decimal value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_TYPE,
                                      BF_MATCHER_EQ, "128", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with hexadecimal value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_TYPE,
                                      BF_MATCHER_IN, "0x81",
                                      false)); // 129 (echo-reply)
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with another named type
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_TYPE,
                                      BF_MATCHER_EQ, "destination-unreachable",
                                      false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 1);
    bf_matcher_dump(matcher, &prefix);
}

static void tcp_port_range(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test TCP_SPORT with RANGE
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_SPORT,
                                      BF_MATCHER_RANGE, "1024-2048", false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_payload_len(matcher), 2 * sizeof(uint16_t));
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test TCP_DPORT with RANGE
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_DPORT,
                                      BF_MATCHER_RANGE, "80-443", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void udp_port_range(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test UDP_SPORT with RANGE
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_UDP_SPORT,
                                      BF_MATCHER_RANGE, "5000-6000", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test UDP_DPORT with RANGE
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_UDP_DPORT,
                                      BF_MATCHER_RANGE, "53-53", false));
    assert_non_null(matcher);
    bf_matcher_dump(matcher, &prefix);
}

static void print_functions(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    const struct bf_matcher_ops *ops;

    (void)state;

    // Test _bf_print_iface via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_IFACE,
                                      BF_MATCHER_EQ, "1", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_IFACE, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_l3_proto via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_L3_PROTO,
                                      BF_MATCHER_EQ, "ipv4", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_L3_PROTO, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_l4_proto via ops (using META_L4_PROTO)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_L4_PROTO,
                                      BF_MATCHER_EQ, "tcp", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_l4_proto via ops (using IP4_PROTO)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_EQ, "udp", false));
    ops = bf_matcher_get_ops(BF_MATCHER_IP4_PROTO, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_l4_port via ops (using TCP_SPORT)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_SPORT,
                                      BF_MATCHER_EQ, "8080", false));
    ops = bf_matcher_get_ops(BF_MATCHER_TCP_SPORT, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_l4_port_range via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_SPORT,
                                      BF_MATCHER_RANGE, "1024-65535", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_SPORT, BF_MATCHER_RANGE);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_probability via ops (integer value)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "50%", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_PROBABILITY, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_probability via ops (fractional value)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, "33.33%", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_PROBABILITY, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_probability via ops (flow_probability, integer value)
    assert_ok(bf_matcher_new_from_raw(&matcher,
                                      BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "50%", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_FLOW_PROBABILITY, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_probability via ops (flow_probability, fractional value)
    assert_ok(bf_matcher_new_from_raw(&matcher,
                                      BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "33.33%", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_FLOW_PROBABILITY, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_mark via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_MARK,
                                      BF_MATCHER_EQ, "0x1234", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_MARK, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_ipv4_addr via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SADDR,
                                      BF_MATCHER_EQ, "192.168.1.1", false));
    ops = bf_matcher_get_ops(BF_MATCHER_IP4_SADDR, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_ipv4_net via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_SNET,
                                      BF_MATCHER_IN, "192.168.0.0/16", false));
    ops = bf_matcher_get_ops(BF_MATCHER_IP4_SNET, BF_MATCHER_IN);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_ipv6_addr via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_SADDR,
                                      BF_MATCHER_EQ, "2001:db8::1", false));
    ops = bf_matcher_get_ops(BF_MATCHER_IP6_SADDR, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_ipv6_net via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP6_DNET,
                                      BF_MATCHER_IN, "2001:db8::/32", false));
    ops = bf_matcher_get_ops(BF_MATCHER_IP6_DNET, BF_MATCHER_IN);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_tcp_flags via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_FLAGS,
                                      BF_MATCHER_ANY, "syn,ack", false));
    ops = bf_matcher_get_ops(BF_MATCHER_TCP_FLAGS, BF_MATCHER_ANY);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_icmp_type via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_TYPE,
                                      BF_MATCHER_EQ, "echo-request", false));
    ops = bf_matcher_get_ops(BF_MATCHER_ICMP_TYPE, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_icmp_code via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                      BF_MATCHER_EQ, "3", false));
    ops = bf_matcher_get_ops(BF_MATCHER_ICMP_CODE, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_icmpv6_type via ops
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_TYPE,
                                      BF_MATCHER_EQ, "echo-request", false));
    ops = bf_matcher_get_ops(BF_MATCHER_ICMPV6_TYPE, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_bytes via ops
    assert_ok(
        bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                "l3+12 { 0xc0, 0x00, 0x02, 0x01 }", false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_BYTES, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);
}

static void error_paths_parse(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test _bf_parse_l3_proto error path with completely invalid input
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_L3_PROTO,
                                       BF_MATCHER_EQ, "not_a_protocol", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_L3_PROTO,
                                       BF_MATCHER_EQ, "99999",
                                       false)); // Too large

    // Test _bf_parse_l4_proto with valid hex values
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_EQ, "0x06", false));
    bf_matcher_free(&matcher);
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                      BF_MATCHER_EQ, "0x11", false));
    bf_matcher_free(&matcher);

    // Test _bf_parse_l4_proto error path with invalid protocol
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                       BF_MATCHER_EQ, "xyz", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                       BF_MATCHER_EQ, "256",
                                       false)); // Too large for uint8_t
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_PROTO,
                                       BF_MATCHER_EQ, "0x100",
                                       false)); // Too large for uint8_t

    // Test _bf_parse_tcp_flags error path with invalid flag
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_FLAGS,
                                       BF_MATCHER_ANY, "invalid_flag", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_TCP_FLAGS,
                                       BF_MATCHER_ANY, "syn,invalid,ack",
                                       false));

    // Test _bf_parse_icmp_code error path with invalid code
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                       BF_MATCHER_EQ, "not_a_number", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                       BF_MATCHER_EQ, "256",
                                       false)); // Too large
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                       BF_MATCHER_EQ, "-1", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                       BF_MATCHER_EQ, "-18446744073709551615",
                                       false)); // strtoul() wraps it to 1
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                       BF_MATCHER_EQ, " 1", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_CODE,
                                       BF_MATCHER_EQ, "", false));

    // Test _bf_parse_u32_range error path with a negative upper bound
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_FLOW_HASH,
                                       BF_MATCHER_RANGE,
                                       "1--18446744073709551615",
                                       false)); // strtoul() wraps it to 1

    // Test _bf_parse_icmp_type error path with invalid type
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_TYPE,
                                       BF_MATCHER_EQ, "invalid-type", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMP_TYPE,
                                       BF_MATCHER_EQ, "999",
                                       false)); // Too large

    // Test _bf_parse_icmpv6_type error path with invalid type
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_TYPE,
                                       BF_MATCHER_EQ, "not-a-type", false));
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_ICMPV6_TYPE,
                                       BF_MATCHER_EQ, "300",
                                       false)); // Too large
}

static void error_paths_print(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    const struct bf_matcher_ops *ops;
    uint32_t invalid_ifindex =
        999999; // Very high interface index unlikely to exist
    uint16_t unknown_ethertype = 0x9999; // Unknown ethertype
    uint8_t unknown_protocol = 255; // Unknown IP protocol
    uint8_t unknown_icmp_type = 254; // Unknown ICMP type (most likely)
    uint8_t unknown_icmpv6_type = 253; // Unknown ICMPv6 type (most likely)

    (void)state;

    // Test _bf_print_iface error path with invalid ifindex (name lookup fails)
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_META_IFACE, BF_MATCHER_EQ,
                             &invalid_ifindex, sizeof(invalid_ifindex), false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_IFACE, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    // This should print the numeric ifindex since name lookup fails
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_l3_proto error path with unknown ethertype
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_META_L3_PROTO, BF_MATCHER_EQ,
                             &unknown_ethertype, sizeof(unknown_ethertype),
                             false));
    ops = bf_matcher_get_ops(BF_MATCHER_META_L3_PROTO, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    // This should print the hex value since ethertype is unknown
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_l4_proto error path with unknown protocol
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_IP4_PROTO, BF_MATCHER_EQ,
                             &unknown_protocol, sizeof(unknown_protocol),
                             false));
    ops = bf_matcher_get_ops(BF_MATCHER_IP4_PROTO, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    // This should print the numeric value since protocol is unknown
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_icmp_type error path with unknown type
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_ICMP_TYPE, BF_MATCHER_EQ,
                             &unknown_icmp_type, sizeof(unknown_icmp_type),
                             false));
    ops = bf_matcher_get_ops(BF_MATCHER_ICMP_TYPE, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    // This should print the numeric value since type is unknown
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);

    // Test _bf_print_icmpv6_type error path with unknown type
    assert_ok(bf_matcher_new(&matcher, BF_MATCHER_ICMPV6_TYPE, BF_MATCHER_EQ,
                             &unknown_icmpv6_type, sizeof(unknown_icmpv6_type),
                             false));
    ops = bf_matcher_get_ops(BF_MATCHER_ICMPV6_TYPE, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_non_null(ops->print);
    // This should print the numeric value since type is unknown
    ops->print(bf_matcher_payload(matcher));
    bf_matcher_free(&matcher);
}

static void ip4_dscp(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test ip4.dscp with decimal value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                      BF_MATCHER_EQ, "16", false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_get_type(matcher), BF_MATCHER_IP4_DSCP);
    bf_matcher_free(&matcher);

    // Test ip4.dscp with hexadecimal value
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                      BF_MATCHER_EQ, "0x10", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 0x10);
    bf_matcher_free(&matcher);

    // Test ip4.dscp with minimum value (0)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                      BF_MATCHER_EQ, "0", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 0);
    bf_matcher_free(&matcher);

    // Test ip4.dscp with maximum value (63)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                      BF_MATCHER_EQ, "63", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 63);
    bf_matcher_free(&matcher);

    // Test ip4.dscp with EQ operator
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                      BF_MATCHER_EQ, "8", false));
    assert_non_null(matcher);
    bf_matcher_free(&matcher);

    // Test ip4.dscp with class name keyword
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                      BF_MATCHER_EQ, "ef", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 46);
    bf_matcher_free(&matcher);

    // Test ip4.dscp with BE alias (case insensitive)
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                      BF_MATCHER_EQ, "BE", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 0);
    bf_matcher_free(&matcher);

    // Test ip4.dscp print function
    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                      BF_MATCHER_EQ, "0x3f", false));
    assert_non_null(matcher);
    assert_int_equal(*(uint8_t *)bf_matcher_payload(matcher), 63);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test ip4.dscp with invalid value (> 63)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                       BF_MATCHER_EQ, "64", false));

    // Test ip4.dscp with invalid hex value (> 0x3f)
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                       BF_MATCHER_EQ, "0x40", false));

    // Test ip4.dscp with invalid class name
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                       BF_MATCHER_EQ, "cs8", false));

    // Test ip4.dscp with invalid string
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                       BF_MATCHER_EQ, "invalid", false));

    // Test ip4.dscp with negative value
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_IP4_DSCP,
                                       BF_MATCHER_EQ, "-1", false));
}

static void meta_flow_probability(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    prefix_t prefix = {};

    (void)state;

    // Test with 0%
    assert_ok(bf_matcher_new_from_raw(&matcher,
                                      BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "0%", false));
    assert_non_null(matcher);
    assert_int_equal(bf_matcher_get_type(matcher),
                     BF_MATCHER_META_FLOW_PROBABILITY);
    assert_int_equal(bf_matcher_get_op(matcher), BF_MATCHER_EQ);
    assert_int_equal(bf_matcher_payload_len(matcher), sizeof(float));
    assert_true(*(float *)bf_matcher_payload(matcher) == 0.0f);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with 50%
    assert_ok(bf_matcher_new_from_raw(&matcher,
                                      BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "50%", false));
    assert_non_null(matcher);
    assert_true(*(float *)bf_matcher_payload(matcher) == 50.0f);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with 100%
    assert_ok(bf_matcher_new_from_raw(&matcher,
                                      BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "100%", false));
    assert_non_null(matcher);
    assert_true(*(float *)bf_matcher_payload(matcher) == 100.0f);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with floating-point value
    assert_ok(bf_matcher_new_from_raw(&matcher,
                                      BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "33.33%", false));
    assert_non_null(matcher);
    assert_true(*(float *)bf_matcher_payload(matcher) > 33.32f);
    assert_true(*(float *)bf_matcher_payload(matcher) < 33.34f);
    bf_matcher_dump(matcher, &prefix);
    bf_matcher_free(&matcher);

    // Test with small floating-point value
    assert_ok(bf_matcher_new_from_raw(&matcher,
                                      BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "0.1%", false));
    assert_non_null(matcher);
    assert_true(*(float *)bf_matcher_payload(matcher) > 0.09f);
    assert_true(*(float *)bf_matcher_payload(matcher) < 0.11f);
    bf_matcher_dump(matcher, &prefix);
}

static void meta_flow_probability_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;

    (void)state;

    // Test with value over 100%
    assert_err(bf_matcher_new_from_raw(&matcher,
                                       BF_MATCHER_META_FLOW_PROBABILITY,
                                       BF_MATCHER_EQ, "101%", false));

    // Test with value slightly over 100%
    assert_err(bf_matcher_new_from_raw(&matcher,
                                       BF_MATCHER_META_FLOW_PROBABILITY,
                                       BF_MATCHER_EQ, "100.01%", false));

    // Test without % sign
    assert_err(bf_matcher_new_from_raw(&matcher,
                                       BF_MATCHER_META_FLOW_PROBABILITY,
                                       BF_MATCHER_EQ, "50", false));

    // Test with negative value
    assert_err(bf_matcher_new_from_raw(&matcher,
                                       BF_MATCHER_META_FLOW_PROBABILITY,
                                       BF_MATCHER_EQ, "-10%", false));
}

static void meta_flow_probability_pack_unpack(void **state)
{
    _free_bf_matcher_ struct bf_matcher *source = NULL;
    _free_bf_matcher_ struct bf_matcher *destination = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    const void *data;
    size_t data_len;

    (void)state;

    // Test pack/unpack for EQ operator with integer percentage
    assert_ok(bf_matcher_new_from_raw(&source, BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "50%", false));
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(source, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(
        bf_matcher_new_from_pack(&destination, bf_rpack_root(rpack), NULL));

    assert_true(bft_matcher_equal(source, destination));
    bf_matcher_free(&source);
    bf_matcher_free(&destination);
    bf_wpack_free(&wpack);
    bf_rpack_free(&rpack);

    // Test pack/unpack with floating-point percentage
    assert_ok(bf_matcher_new_from_raw(&source, BF_MATCHER_META_FLOW_PROBABILITY,
                                      BF_MATCHER_EQ, "33.33%", false));
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(source, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));

    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(
        bf_matcher_new_from_pack(&destination, bf_rpack_root(rpack), NULL));

    assert_true(bft_matcher_equal(source, destination));
}

static void bytes_anchor_conversions(void **state)
{
    enum bf_matcher_bytes_anchor anchor;

    (void)state;

    for (enum bf_matcher_bytes_anchor a = 0; a < _BF_MATCHER_BYTES_ANCHOR_MAX;
         ++a) {
        const char *str = bf_matcher_bytes_anchor_to_str(a);

        assert_non_null(str);
        assert_ok(bf_matcher_bytes_anchor_from_str(str, &anchor));
        assert_int_equal(anchor, a);
    }

    assert_ok(bf_matcher_bytes_anchor_from_str("L3", &anchor));
    assert_int_equal(anchor, BF_MATCHER_BYTES_ANCHOR_L3);
    assert_ok(bf_matcher_bytes_anchor_from_str("L4", &anchor));
    assert_int_equal(anchor, BF_MATCHER_BYTES_ANCHOR_L4);

    assert_err(bf_matcher_bytes_anchor_from_str("", &anchor));
    assert_err(bf_matcher_bytes_anchor_from_str("l2", &anchor));
    assert_err(bf_matcher_bytes_anchor_from_str("l5", &anchor));
    assert_err(bf_matcher_bytes_anchor_from_str("invalid", &anchor));
}

static void meta_bytes(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    _free_bf_matcher_ struct bf_matcher *copy = NULL;
    _free_bf_matcher_ struct bf_matcher *restored = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    const struct bf_matcher_meta *meta;
    const struct bf_matcher_ops *ops;
    struct bf_matcher_bytes bytes;
    const void *data;
    size_t data_len;
    prefix_t prefix = {};
    char max_payload[512];
    int pos;

    (void)state;

    meta = bf_matcher_get_meta(BF_MATCHER_META_BYTES);
    assert_non_null(meta);
    assert_int_equal(meta->layer, BF_MATCHER_NO_LAYER);
    assert_int_not_equal(meta->unsupported_hooks &
                             BF_FLAG(BF_HOOK_CGROUP_SOCK_ADDR_CONNECT4),
                         0);
    assert_int_not_equal(meta->unsupported_hooks &
                             BF_FLAG(BF_HOOK_CGROUP_SOCK_ADDR_CONNECT6),
                         0);
    assert_int_not_equal(meta->unsupported_hooks &
                             BF_FLAG(BF_HOOK_CGROUP_SOCK_ADDR_SENDMSG4),
                         0);
    assert_int_not_equal(meta->unsupported_hooks &
                             BF_FLAG(BF_HOOK_CGROUP_SOCK_ADDR_SENDMSG6),
                         0);
    assert_int_equal(meta->unsupported_hooks & BF_FLAG(BF_HOOK_XDP), 0);
    assert_int_equal(meta->unsupported_hooks & BF_FLAG(BF_HOOK_TC_INGRESS), 0);
    assert_int_equal(meta->unsupported_hooks & BF_FLAG(BF_HOOK_NF_LOCAL_IN), 0);
    assert_int_equal(
        meta->unsupported_hooks & BF_FLAG(BF_HOOK_CGROUP_SKB_INGRESS), 0);

    ops = bf_matcher_get_ops(BF_MATCHER_META_BYTES, BF_MATCHER_EQ);
    assert_non_null(ops);
    assert_int_equal(ops->ref_payload_size, sizeof(struct bf_matcher_bytes));
    assert_null(bf_matcher_get_ops(BF_MATCHER_META_BYTES, BF_MATCHER_IN));
    assert_null(bf_matcher_get_ops(BF_MATCHER_META_BYTES, BF_MATCHER_RANGE));
    assert_null(bf_matcher_get_ops(BF_MATCHER_META_BYTES, BF_MATCHER_ANY));
    assert_null(bf_matcher_get_ops(BF_MATCHER_META_BYTES, BF_MATCHER_ALL));

    // Basic L3 hex payload
    assert_ok(
        bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                                "l3+12 { 0xc0, 0x00, 0x02, 0x01 }", false));
    assert_int_equal(bf_matcher_get_type(matcher), BF_MATCHER_META_BYTES);
    assert_int_equal(bf_matcher_get_op(matcher), BF_MATCHER_EQ);
    assert_false(bf_matcher_get_negate(matcher));
    assert_int_equal(bf_matcher_payload_len(matcher), sizeof(bytes));
    memcpy(&bytes, bf_matcher_payload(matcher), sizeof(bytes));
    assert_int_equal(bytes.anchor, BF_MATCHER_BYTES_ANCHOR_L3);
    assert_int_equal(bytes.offset, 12);
    assert_int_equal(bytes.len, 4);
    assert_int_equal(bytes.padding, 0);
    assert_int_equal(bytes.data[0], 0xc0);
    assert_int_equal(bytes.data[1], 0x00);
    assert_int_equal(bytes.data[2], 0x02);
    assert_int_equal(bytes.data[3], 0x01);
    bf_matcher_dump(matcher, &prefix);

    // Copy and pack/unpack round-trip
    assert_ok(bf_matcher_new_from_copy(&copy, matcher));
    assert_true(bft_matcher_equal(matcher, copy));
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_matcher_pack(matcher, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));
    assert_ok(bf_rpack_new(&rpack, data, data_len));
    assert_ok(bf_matcher_new_from_pack(&restored, bf_rpack_root(rpack), NULL));
    assert_true(bft_matcher_equal(matcher, restored));
    bf_matcher_free(&matcher);
    bf_matcher_free(&copy);
    bf_matcher_free(&restored);
    bf_wpack_free(&wpack);
    bf_rpack_free(&rpack);

    // Mixed decimal/hex, case-insensitive anchor, whitespace, negate
    assert_ok(bf_matcher_new_from_raw(
        &matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
        "L4+65535{\n 0, 08, 255 , 0x00, 0XAB, 0xff \n}  ", true));
    assert_true(bf_matcher_get_negate(matcher));
    memcpy(&bytes, bf_matcher_payload(matcher), sizeof(bytes));
    assert_int_equal(bytes.anchor, BF_MATCHER_BYTES_ANCHOR_L4);
    assert_int_equal(bytes.offset, 65535);
    assert_int_equal(bytes.len, 6);
    assert_int_equal(bytes.data[0], 0);
    assert_int_equal(bytes.data[1], 8);
    assert_int_equal(bytes.data[2], 255);
    assert_int_equal(bytes.data[3], 0x00);
    assert_int_equal(bytes.data[4], 0xab);
    assert_int_equal(bytes.data[5], 0xff);
    bf_matcher_free(&matcher);

    // Maximum length (64 bytes)
    pos = snprintf(max_payload, sizeof(max_payload), "l4+0 { ");
    for (int i = 0; i < BF_MATCHER_META_BYTES_MAX_LEN; ++i) {
        pos += snprintf(max_payload + pos, sizeof(max_payload) - (size_t)pos,
                        "%s0x%02x", i ? ", " : "", i);
    }
    (void)snprintf(max_payload + pos, sizeof(max_payload) - (size_t)pos, " }");

    assert_ok(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_BYTES,
                                      BF_MATCHER_EQ, max_payload, false));
    memcpy(&bytes, bf_matcher_payload(matcher), sizeof(bytes));
    assert_int_equal(bytes.len, BF_MATCHER_META_BYTES_MAX_LEN);
    for (uint8_t i = 0; i < BF_MATCHER_META_BYTES_MAX_LEN; ++i)
        assert_int_equal(bytes.data[i], i);
}

static void meta_bytes_invalid(void **state)
{
    _free_bf_matcher_ struct bf_matcher *matcher = NULL;
    _free_bf_set_ struct bf_set *set = NULL;
    const enum bf_matcher_type key[] = {BF_MATCHER_META_BYTES};
    struct bf_matcher_bytes bytes = {};
    char over_payload[512];
    int pos;
    const char *invalid_raw[] = {
        "",
        "l3 { 0x45 }",
        "l4 { 0x01 }",
        "l2+0 { 0x01 }",
        "l5+0 { 0x01 }",
        "+0 { 0x01 }",
        "toolonganchor+0 { 0x01 }",
        "l3+ { 0x01 }",
        "l3+-1 { 0x01 }",
        "l3+-18446744073709551615 { 0x01 }",
        "l3++1 { 0x01 }",
        "l3+0x10 { 0x01 }",
        "l3+abc { 0x01 }",
        "l3+12a { 0x01 }",
        "l3+65536 { 0x01 }",
        "l3+4294967296 { 0x01 }",
        "l3+99999999999999999999 { 0x01 }",
        "l3+0",
        "l3+0 {}",
        "l3+0 { }",
        "l3+0 { 0x01",
        "l3+0 { 0x01 } extra",
        "l3+0 { , 0x01 }",
        "l3+0 { 0x01, }",
        "l3+0 { 0x01,, 0x02 }",
        "l3+0 { 0x01 0x02 }",
        "l3+0 { 0x }",
        "l3+0 { 0x0x10 }",
        "l3+0 { 0x100 }",
        "l3+0 { 256 }",
        "l3+0 { -1 }",
        "l3+0 { -18446744073709551615 }",
        "l3+0 { 0x1g }",
        "l3+0 { ff }",
        "l3+0 { 12a }",
    };

    (void)state;

    for (size_t i = 0; i < ARRAY_SIZE(invalid_raw); ++i) {
        assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_BYTES,
                                           BF_MATCHER_EQ, invalid_raw[i],
                                           false));
        assert_null(matcher);
    }

    // 65 bytes exceeds BF_MATCHER_META_BYTES_MAX_LEN
    pos = snprintf(over_payload, sizeof(over_payload), "l3+0 { ");
    for (int i = 0; i <= BF_MATCHER_META_BYTES_MAX_LEN; ++i) {
        pos += snprintf(over_payload + pos, sizeof(over_payload) - (size_t)pos,
                        "%s0x00", i ? ", " : "");
    }
    (void)snprintf(over_payload + pos, sizeof(over_payload) - (size_t)pos,
                   " }");
    assert_err(bf_matcher_new_from_raw(&matcher, BF_MATCHER_META_BYTES,
                                       BF_MATCHER_EQ, over_payload, false));
    assert_null(matcher);

    // Direct bf_matcher_new() rejects malformed payloads
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                              NULL, 0, false));
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                              &bytes, sizeof(bytes) - 1, false));

    bytes.anchor = BF_MATCHER_BYTES_ANCHOR_L3;
    bytes.len = 0;
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                              &bytes, sizeof(bytes), false));

    bytes.len = BF_MATCHER_META_BYTES_MAX_LEN + 1;
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                              &bytes, sizeof(bytes), false));

    bytes.len = 1;
    bytes.anchor = _BF_MATCHER_BYTES_ANCHOR_MAX;
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                              &bytes, sizeof(bytes), false));

    bytes.anchor = (enum bf_matcher_bytes_anchor) - 1;
    assert_err(bf_matcher_new(&matcher, BF_MATCHER_META_BYTES, BF_MATCHER_EQ,
                              &bytes, sizeof(bytes), false));
    assert_null(matcher);

    // Unpack rejects corrupted/misaligned/invalid payloads
    {
        struct bf_matcher_bytes bad_anchor = {
            .anchor = _BF_MATCHER_BYTES_ANCHOR_MAX,
            .len = 1,
        };
        struct bf_matcher_bytes bad_zero_len = {
            .anchor = BF_MATCHER_BYTES_ANCHOR_L3,
            .len = 0,
        };
        struct bf_matcher_bytes bad_long_len = {
            .anchor = BF_MATCHER_BYTES_ANCHOR_L4,
            .len = BF_MATCHER_META_BYTES_MAX_LEN + 1,
        };
        uint8_t oversized[sizeof(struct bf_matcher_bytes) + 1] = {};
        const struct
        {
            enum bf_matcher_op op;
            const void *payload;
            size_t len;
        } cases[] = {
            {BF_MATCHER_EQ, &bad_anchor, sizeof(bad_anchor)},
            {BF_MATCHER_EQ, &bad_zero_len, sizeof(bad_zero_len)},
            {BF_MATCHER_EQ, &bad_long_len, sizeof(bad_long_len)},
            {BF_MATCHER_EQ, &bad_zero_len, sizeof(bad_zero_len) - 1},
            {BF_MATCHER_EQ, oversized, sizeof(oversized)},
            {BF_MATCHER_RANGE, &bad_anchor, sizeof(bad_anchor)},
        };

        for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
            _free_bf_wpack_ bf_wpack_t *wpack = NULL;
            _free_bf_rpack_ bf_rpack_t *rpack = NULL;
            const void *data;
            size_t data_len;

            assert_ok(bf_wpack_new(&wpack));
            bf_wpack_kv_int(wpack, "type", BF_MATCHER_META_BYTES);
            bf_wpack_kv_int(wpack, "op", cases[i].op);
            bf_wpack_kv_bin(wpack, "payload", cases[i].payload, cases[i].len);
            assert_ok(bf_wpack_get_data(wpack, &data, &data_len));
            assert_ok(bf_rpack_new(&rpack, data, data_len));
            assert_err(
                bf_matcher_new_from_pack(&matcher, bf_rpack_root(rpack), NULL));
            assert_null(matcher);
        }
    }

    // Sets reject meta.bytes
    assert_err(bf_set_new(&set, "bad", key, ARRAY_SIZE(key)));
    assert_null(set);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(new_and_free),
        cmocka_unit_test(copy_payload_survives_source_free),
        cmocka_unit_test(copy_preserves_empty_payload),
        cmocka_unit_test(set_pointer_round_trip),
        cmocka_unit_test(anonymous_set_copy_and_round_trip),
        cmocka_unit_test(anonymous_set_failures_preserve_destination),
        cmocka_unit_test(anonymous_set_empty),
        cmocka_unit_test(anonymous_set_pointer_rejected),
        cmocka_unit_test(set_invalid_input),
        cmocka_unit_test(named_set_failures_preserve_destination),
        cmocka_unit_test(set_binary_payload_rejected),
        cmocka_unit_test(new_with_payload),
        cmocka_unit_test(getters),
        cmocka_unit_test(pack_and_unpack),
        cmocka_unit_test(pack_and_unpack_small_payload),
        cmocka_unit_test(pack_and_unpack_with_negate),
        cmocka_unit_test(unpack_without_negate_defaults_false),
        cmocka_unit_test(unpack_invalid_payload),
        cmocka_unit_test(unpack_meta_l4_proto),
        cmocka_unit_test(dump),
        cmocka_unit_test(dump_small_payload),
        cmocka_unit_test(dump_ipv4_addr),
        cmocka_unit_test(dump_ipv6_addr),
        cmocka_unit_test(dump_port),
        cmocka_unit_test(dump_l4_proto),
        cmocka_unit_test(dump_tcp_flags),
        cmocka_unit_test(dump_icmp_type),
        cmocka_unit_test(dump_various_ops),
        cmocka_unit_test(matcher_type_to_str),
        cmocka_unit_test(matcher_type_from_str),
        cmocka_unit_test(matcher_op_to_str),
        cmocka_unit_test(matcher_op_from_str),
        cmocka_unit_test(tcp_flag_conversions),
        cmocka_unit_test(ethertype_conversions),
        cmocka_unit_test(ipproto_conversions),
        cmocka_unit_test(dscp_class_conversions),
        cmocka_unit_test(icmp_type_conversions),
        cmocka_unit_test(icmpv6_type_conversions),
        cmocka_unit_test(get_meta),
        cmocka_unit_test(get_ops),
        cmocka_unit_test(meta_iface),
        cmocka_unit_test(meta_iface_invalid),
        cmocka_unit_test(meta_l3_proto),
        cmocka_unit_test(meta_probability),
        cmocka_unit_test(meta_probability_invalid),
        cmocka_unit_test(meta_probability_pack_unpack),
        cmocka_unit_test(meta_sport_dport),
        cmocka_unit_test(meta_sport_dport_range),
        cmocka_unit_test(meta_sport_dport_range_invalid),
        cmocka_unit_test(meta_mark),
        cmocka_unit_test(meta_mark_invalid),
        cmocka_unit_test(meta_pid),
        cmocka_unit_test(meta_pid_invalid),
        cmocka_unit_test(new_from_raw_ip4_addr),
        cmocka_unit_test(new_from_raw_ip6_addr),
        cmocka_unit_test(new_from_raw_port),
        cmocka_unit_test(new_from_raw_proto),
        cmocka_unit_test(new_from_raw_invalid),
        cmocka_unit_test(ipv4_network_matchers),
        cmocka_unit_test(ipv6_network_matchers),
        cmocka_unit_test(ipv4_network_invalid),
        cmocka_unit_test(ipv6_network_invalid),
        cmocka_unit_test(icmp_code),
        cmocka_unit_test(icmpv6_code),
        cmocka_unit_test(ip6_dscp),
        cmocka_unit_test(ip6_dscp_invalid),
        cmocka_unit_test(icmpv6_type),
        cmocka_unit_test(tcp_port_range),
        cmocka_unit_test(udp_port_range),
        cmocka_unit_test(print_functions),
        cmocka_unit_test(error_paths_parse),
        cmocka_unit_test(error_paths_print),
        cmocka_unit_test(ip4_dscp),
        cmocka_unit_test(meta_flow_probability),
        cmocka_unit_test(meta_flow_probability_invalid),
        cmocka_unit_test(meta_flow_probability_pack_unpack),
        cmocka_unit_test(bytes_anchor_conversions),
        cmocka_unit_test(meta_bytes),
        cmocka_unit_test(meta_bytes_invalid),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
