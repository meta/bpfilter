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
                               NULL, NULL, NULL));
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

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(empty_negated_set_header_guard),
    };

    return cmocka_run_group_tests(tests, bft_setup_ctx, bft_teardown_ctx);
}
