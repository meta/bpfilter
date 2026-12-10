/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include "cgen/codegen.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>

#include <bpfilter/chain.h>
#include <bpfilter/helper.h>
#include <bpfilter/rule.h>
#include <bpfilter/set.h>

#include "cgen/handle.h"
#include "cgen/prog/map.h"
#include "fake.h"
#include "mock.h"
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

/* Add to `handle` a hash set map with 4-byte keys and 1-byte values, backed
 * by a file descriptor that is not a BPF map. */
static void _add_set_map(struct bf_handle *handle, const char *name,
                         size_t n_elems)
{
    struct bf_map *map = calloc(1, sizeof(*map));

    assert_non_null(map);
    map->type = BF_MAP_TYPE_SET;
    map->bpf_type = BF_BPF_MAP_TYPE_HASH;
    map->key_size = 4;
    map->value_size = 1;
    map->n_elems = n_elems;
    bf_strncpy(map->name, BPF_OBJ_NAME_LEN, name);
    assert_fd(map->fd = open("/dev/null", O_RDONLY));
    assert_ok(bf_list_push(&handle->sets, (void **)&map));
}

static void set_update_reuses_unchanged_set_maps(void **state)
{
    const struct
    {
        size_t keep_n_elems;
        size_t n_reused;
    } cases[] = {
        {1, 1},
        // The map of the unchanged set doesn't have the expected capacity
        {5, 0},
    };

    (void)state;

    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        _free_bf_chain_ struct bf_chain *chain = NULL;
        _free_bf_handle_ struct bf_handle *old_handle = NULL;
        _free_bf_handle_ struct bf_handle *handle = NULL;
        _free_bf_codegen_ struct bf_codegen *program = NULL;
        _free_bf_set_ struct bf_set *keep = NULL;
        _free_bf_set_ struct bf_set *peer = NULL;
        _free_bf_set_ struct bf_set *changed = NULL;
        const struct bf_set *changed_ref;

        assert_ok(bf_chain_new(&chain, "test", BF_HOOK_XDP, BF_VERDICT_ACCEPT,
                               NULL, NULL));
        assert_ok(
            bf_set_new_from_raw(&keep, "keep", "(ip4.daddr)", "{192.0.2.1}"));
        assert_ok(
            bf_set_new_from_raw(&peer, "peer", "(ip4.saddr)", "{192.0.2.1}"));
        assert_ok(bf_set_new_from_raw(&changed, "changed", "(ip4.saddr)",
                                      "{192.0.2.2}"));
        changed_ref = changed;
        assert_ok(bf_hashset_add(&chain->sets, (void **)&keep));
        assert_ok(bf_hashset_add(&chain->sets, (void **)&peer));
        assert_ok(bf_hashset_add(&chain->sets, (void **)&changed));

        /* The replaced program has a map for each group: `keep` alone, and
         * `peer` with `changed`, which share a key format. */
        assert_ok(bf_handle_new(&old_handle, "test"));
        _add_set_map(old_handle, "bf_set_00000000", cases[i].keep_n_elems);
        _add_set_map(old_handle, "bf_set_00000001", 2);

        assert_ok(bf_handle_new(&handle, "test"));
        assert_ok(bf_codegen_new(&program, chain, handle));
        program->old_handle = old_handle;
        program->changed_set = changed_ref;
        assert_ok(bf_codegen_generate(program));
        assert_int_equal(bf_list_size(&program->set_groups), 2);

        /* No map can be created: loading fails on the first map that is not
         * reused. The group of the changed set is never reused. */
        {
            _clean_bft_mock_ bft_mock mock = bft_mock_get(syscall);
            (void)mock;

            bft_mock_syscall_set_retval(-EPERM);
            assert_err(bf_codegen_load(program));
        }

        assert_int_equal(bf_list_size(&handle->sets), cases[i].n_reused);
        if (cases[i].n_reused) {
            const struct bf_map *map =
                bf_list_node_get_data(bf_list_get_head(&handle->sets));

            assert_string_equal(map->name, "bf_set_00000000");
        }
    }
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(empty_negated_set_header_guard),
        cmocka_unit_test(set_update_reuses_unchanged_set_maps),
    };

    return cmocka_run_group_tests(tests, bft_setup_ctx, bft_teardown_ctx);
}
