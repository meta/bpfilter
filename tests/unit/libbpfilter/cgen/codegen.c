/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include "cgen/codegen.h"

#include <bpfilter/chain.h>
#include <bpfilter/rule.h>
#include <bpfilter/set.h>

#include "cgen/handle.h"
#include "fake.h"
#include "test.h"

static void terminal_rule_reachability(void **state)
{
    const struct
    {
        enum bf_verdict verdict;
        uint32_t counters;
    } cases[] = {
        {BF_VERDICT_DROP, BF_FLAGS(0, 3)},
        {BF_VERDICT_CONTINUE, BF_FLAGS(0, 1, 2, 3)},
    };

    (void)state;

    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        _free_bf_chain_ struct bf_chain *chain = NULL;
        _free_bf_handle_ struct bf_handle *handle = NULL;
        _free_bf_codegen_ struct bf_codegen *program = NULL;
        _free_bf_rule_ struct bf_rule *rule = NULL;
        _free_bf_rule_ struct bf_rule *later_rule = NULL;
        uint32_t counters = 0;

        assert_ok(bf_chain_new(&chain, "test", BF_HOOK_XDP, BF_VERDICT_ACCEPT,
                               NULL, NULL));
        assert_ok(bf_rule_new(&rule));
        rule->verdict = cases[i].verdict;
        rule->has_counters = true;
        assert_ok(bf_chain_add_rule(chain, rule));
        TAKE_PTR(rule);

        assert_ok(bf_rule_new(&later_rule));
        later_rule->verdict = BF_VERDICT_CONTINUE;
        later_rule->has_counters = true;
        assert_ok(bf_chain_add_rule(chain, later_rule));
        TAKE_PTR(later_rule);

        assert_ok(bf_handle_new(&handle, "test"));
        assert_ok(bf_codegen_new(&program, chain, handle));
        assert_ok(bf_codegen_generate(program));

        // Counter map loads occupy two slots followed by the index in R3.
        bf_list_foreach (&program->fixups, fixup_node) {
            const struct bf_fixup *fixup = bf_list_node_get_data(fixup_node);
            const struct bpf_insn *index;

            if (fixup->type != BF_FIXUP_TYPE_COUNTERS_MAP_FD)
                continue;

            index = bf_vector_get(&program->img, fixup->insn + 2);
            assert_non_null(index);
            assert_int_equal(index->code, BPF_ALU | BPF_MOV | BPF_K);
            assert_int_equal(index->dst_reg, BPF_REG_3);
            assert_true(index->imm >= 0 && index->imm <= 3);
            counters |= BF_FLAG(index->imm);
        }

        // The first two slots count rules, then come policy and parser errors.
        assert_int_equal(counters, cases[i].counters);
    }
}

static void meta_probability_sampling(void **state)
{
    const struct
    {
        float probability;
        bool negate;
        size_t samples;
    } cases[] = {
        {100.0F, false, 0},
        {0.0F, true, 0},
        {50.0F, false, 1},
        {50.0F, true, 1},
    };

    (void)state;

    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        _free_bf_chain_ struct bf_chain *chain = NULL;
        _free_bf_handle_ struct bf_handle *handle = NULL;
        _free_bf_codegen_ struct bf_codegen *program = NULL;
        _free_bf_rule_ struct bf_rule *rule = NULL;
        size_t samples = 0;

        assert_ok(bf_chain_new(&chain, "test", BF_HOOK_XDP, BF_VERDICT_ACCEPT,
                               NULL, NULL));
        assert_ok(bf_rule_new(&rule));
        rule->verdict = BF_VERDICT_DROP;
        assert_ok(bf_rule_add_matcher(rule, BF_MATCHER_META_PROBABILITY,
                                      BF_MATCHER_EQ, &cases[i].probability,
                                      sizeof(cases[i].probability),
                                      cases[i].negate));
        assert_ok(bf_chain_add_rule(chain, rule));
        TAKE_PTR(rule);
        assert_ok(bf_handle_new(&handle, "test"));
        assert_ok(bf_codegen_new(&program, chain, handle));
        assert_ok(bf_codegen_generate(program));

        bf_vector_foreach (&program->img, elem) {
            const struct bpf_insn *insn = elem;

            if (insn->code == (BPF_JMP | BPF_CALL) && insn->src_reg == 0 &&
                insn->imm == BPF_FUNC_get_prandom_u32)
                ++samples;
        }

        assert_int_equal(samples, cases[i].samples);
    }
}

static void empty_negated_set_header_guard(void **state)
{
    const struct
    {
        enum bf_hook hook;
        const char *key;
        bool needs_guard;
    } cases[] = {
        {BF_HOOK_XDP, "(tcp.dport)", true},
        {BF_HOOK_XDP, "(meta.dport)", true},
        {BF_HOOK_XDP, "(ip4.saddr)", false},
        {BF_HOOK_XDP, "(ip4.snet)", false},
        {BF_HOOK_CGROUP_SOCK_ADDR_CONNECT4, "(tcp.dport)", false},
    };

    (void)state;

    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        _free_bf_chain_ struct bf_chain *chain = NULL;
        _free_bf_handle_ struct bf_handle *handle = NULL;
        _free_bf_codegen_ struct bf_codegen *program = NULL;
        _free_bf_rule_ struct bf_rule *rule = NULL;
        _free_bf_set_ struct bf_set *set = NULL;
        bool has_guard = false;

        assert_ok(bf_chain_new(&chain, "test", cases[i].hook, BF_VERDICT_ACCEPT,
                               NULL, NULL));
        assert_ok(bf_set_new_from_raw(&set, "empty", cases[i].key, "{}"));
        assert_ok(bf_rule_new(&rule));
        assert_ok(bft_rule_add_named_set_matcher(rule, set, true));
        assert_ok(bf_hashset_add(&chain->sets, (void **)&set));
        assert_ok(bf_list_push(&chain->rules, (void **)&rule));
        assert_ok(bf_handle_new(&handle, "test"));
        assert_ok(bf_codegen_new(&program, chain, handle));
        assert_ok(bf_codegen_generate(program));
        assert_int_equal(bf_list_size(&program->set_groups), 0);

        for (size_t insn = 0; insn + 1 < program->img.size; ++insn) {
            const struct bpf_insn *load = bf_vector_get(&program->img, insn);
            const struct bpf_insn *jump =
                bf_vector_get(&program->img, insn + 1);

            if (load->code == (BPF_LDX | BPF_MEM | BPF_DW) &&
                load->src_reg == BPF_REG_10 &&
                load->off == BF_PROG_CTX_OFF(l4_hdr) &&
                jump->code == (BPF_JMP | BPF_JEQ | BPF_K) &&
                jump->dst_reg == load->dst_reg && jump->imm == 0 &&
                jump->off > 0) {
                has_guard = true;
                break;
            }
        }

        assert_int_equal(has_guard, cases[i].needs_guard);
    }
}

static void ip6_exthdr_mask_is_zeroed(void **state)
{
    _free_bf_chain_ struct bf_chain *chain = NULL;
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _free_bf_codegen_ struct bf_codegen *program = NULL;
    _free_bf_rule_ struct bf_rule *rule = NULL;
    uint8_t exthdrs = 1 << BF_IPV6_EXTHDR_FRAG;
    ssize_t zeroed = -1;
    ssize_t loaded = -1;

    (void)state;

    assert_ok(bf_chain_new(&chain, "test", BF_HOOK_XDP, BF_VERDICT_ACCEPT, NULL,
                           NULL));
    assert_ok(bf_rule_new(&rule));
    rule->verdict = BF_VERDICT_DROP;
    assert_ok(bf_rule_add_matcher(rule, BF_MATCHER_IP6_EXTHDR, BF_MATCHER_ANY,
                                  &exthdrs, sizeof(exthdrs), true));
    assert_ok(bf_list_push(&chain->rules, (void **)&rule));
    assert_ok(bf_handle_new(&handle, "test"));
    assert_ok(bf_codegen_new(&program, chain, handle));
    assert_ok(bf_codegen_generate(program));

    /* Packets without extension header don't go through the IPv6 parser:
     * the matcher would read an uninitialized stack byte if the mask wasn't
     * zeroed before it is loaded. */
    for (size_t i = 0; i < program->img.size; ++i) {
        const struct bpf_insn *insn = bf_vector_get(&program->img, i);

        if (insn->dst_reg == BPF_REG_10 &&
            insn->code == (BPF_ST | BPF_MEM | BPF_B) &&
            insn->off == BF_PROG_CTX_OFF(ipv6_eh) && insn->imm == 0 &&
            zeroed < 0)
            zeroed = (ssize_t)i;

        if (insn->src_reg == BPF_REG_10 &&
            insn->code == (BPF_LDX | BPF_MEM | BPF_B) &&
            insn->off == BF_PROG_CTX_OFF(ipv6_eh) && loaded < 0)
            loaded = (ssize_t)i;
    }

    assert_true(zeroed >= 0);
    assert_true(loaded >= 0);
    assert_true(zeroed < loaded);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(terminal_rule_reachability),
        cmocka_unit_test(meta_probability_sampling),
        cmocka_unit_test(empty_negated_set_header_guard),
        cmocka_unit_test(ip6_exthdr_mask_is_zeroed),
    };

    return cmocka_run_group_tests(tests, bft_setup_ctx, bft_teardown_ctx);
}
