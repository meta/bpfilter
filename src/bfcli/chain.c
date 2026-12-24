
/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include "chain.h"

#include <argp.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <endian.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <time.h>
#include <unistd.h>

#include <bpfilter/bpfilter.h>
#include <bpfilter/chain.h>
#include <bpfilter/core/list.h>
#include <bpfilter/counter.h>
#include <bpfilter/helper.h>
#include <bpfilter/hook.h>
#include <bpfilter/logger.h>
#include <bpfilter/set.h>

#include "helper.h"
#include "opts.h"
#include "print.h"
#include "ruleset.h"

#define BF_RB_POLL_TIMEOUT 1000

static int _bfc_get_chain_from_ruleset(const struct bfc_ruleset *ruleset,
                                       const char *name,
                                       struct bf_chain **chain,
                                       struct bf_hookopts **hookopts)
{
    struct bf_chain *_chain = NULL;
    struct bf_hookopts *_hookopts = NULL;

    if (bf_list_is_empty(&ruleset->chains))
        return bf_err_r(-ENOENT, "no chain define in source");

    if (!name && bf_list_size(&ruleset->chains) > 1) {
        return bf_err_r(
            -E2BIG, "multiple chains defined in source, but no name specified");
    }

    if (!name && bf_list_size(&ruleset->chains) == 1) {
        _chain = bf_list_node_get_data(bf_list_get_head(&ruleset->chains));
        _hookopts = bf_list_node_get_data(bf_list_get_head(&ruleset->hookopts));
    } else {
        // Name is defined, and we have at least 1 chain in the list
        for (struct bf_list_node *
                 chain_node = bf_list_get_head(&ruleset->chains),
                *hookopts_node = bf_list_get_head(&ruleset->hookopts);
             chain_node && hookopts_node;
             chain_node = bf_list_node_next(chain_node),
                hookopts_node = bf_list_node_next(hookopts_node)) {
            struct bf_chain *chain_tmp = bf_list_node_get_data(chain_node);

            if (bf_streq(chain_tmp->name, name)) {
                _chain = chain_tmp;
                _hookopts = bf_list_node_get_data(hookopts_node);
                break;
            }
        }
    }

    if (_chain)
        *chain = _chain;
    else
        return bf_err_r(-ENOENT, "chain '%s' not found", name);

    if (_hookopts)
        *hookopts = _hookopts;

    return 0;
}

int bfc_chain_set(const struct bfc_opts *opts)
{
    struct bf_chain *chain = NULL;
    struct bf_hookopts *hookopts = NULL;
    _clean_bfc_ruleset_ struct bfc_ruleset ruleset = bfc_ruleset_default();
    int r;

    if (opts->from_str)
        r = bfc_parse_str(opts->from_str, &ruleset);
    else
        r = bfc_parse_file(opts->from_file, &ruleset);
    if (r)
        return bf_err_r(r, "failed to parse the chain(s)");

    r = _bfc_get_chain_from_ruleset(&ruleset, opts->name, &chain, &hookopts);
    if (r)
        return r;

    if (!opts->dry_run) {
        r = bf_chain_set(chain, hookopts);
        if (r)
            return bf_err_r(r, "unknown error");
    } else {
        bf_info("--dry-run used, chain not set");
    }

    return 0;
}

int bfc_chain_get(const struct bfc_opts *opts)
{
    _free_bf_chain_ struct bf_chain *chain = NULL;
    _free_bf_hookopts_ struct bf_hookopts *hookopts = NULL;
    int r;

    r = bf_chain_get(opts->name, &chain, &hookopts);
    if (r == -ENOENT)
        return bf_err_r(r, "chain '%s' not found", opts->name);
    if (r)
        return bf_err_r(r, "unknown error");

    bfc_chain_dump(chain, hookopts, opts->no_set_content);

    return 0;
}

static int _bf_handle_rb_log(void *ctx, void *data, size_t data_size)
{
    struct bf_log *log = data;

    (void)ctx;
    (void)data_size;

    return bfc_print_log(log);
}

int bfc_chain_logs(const struct bfc_opts *opts)
{
    _cleanup_close_ int fd = -1;
    struct ring_buffer *rb;
    int r;

    fd = bf_chain_logs_fd(opts->name);
    if (fd < 0) {
        return bf_err_r(fd, "failed to request '%s' logs buffer FD",
                        opts->name);
    }

    rb = ring_buffer__new(fd, _bf_handle_rb_log, NULL, NULL);
    if (!rb)
        return bf_err_r(-EINVAL, "failed to create libbpf ring buffer");

    while (1) {
        r = ring_buffer__poll(rb, BF_RB_POLL_TIMEOUT);
        if (r == -EINTR)
            continue;

        if (r < 0) {
            r = bf_err_r(r, "failed to poll ring buffer");
            break;
        }
    }

    ring_buffer__free(rb);

    return r;
}

int bfc_chain_load(const struct bfc_opts *opts)
{
    struct bf_chain *chain = NULL;
    struct bf_hookopts *hookopts = NULL;
    _clean_bfc_ruleset_ struct bfc_ruleset ruleset = bfc_ruleset_default();
    int r;

    if (opts->from_str)
        r = bfc_parse_str(opts->from_str, &ruleset);
    else
        r = bfc_parse_file(opts->from_file, &ruleset);
    if (r)
        return bf_err_r(r, "failed to parse the chain(s)");

    r = _bfc_get_chain_from_ruleset(&ruleset, opts->name, &chain, &hookopts);
    if (r)
        return r;

    if (hookopts)
        bf_warn("Hook options are ignored when loading a chain");

    if (!opts->dry_run) {
        r = bf_chain_load(chain);
        if (r)
            return bf_err_r(r, "unknown error");
    } else {
        bf_info("--dry-run used, chain not loaded");
    }

    return 0;
}

int bfc_chain_attach(const struct bfc_opts *opts)
{
    int r;

    r = bf_chain_attach(opts->name, &opts->hookopts);
    if (r == -ENOENT)
        return bf_err_r(r, "chain '%s' not found", opts->name);
    if (r)
        return bf_err_r(r, "unknown error");

    return r;
}

int bfc_chain_update(const struct bfc_opts *opts)
{
    struct bf_chain *chain = NULL;
    struct bf_hookopts *hookopts = NULL;
    _clean_bfc_ruleset_ struct bfc_ruleset ruleset = bfc_ruleset_default();
    int r;

    if (opts->from_str)
        r = bfc_parse_str(opts->from_str, &ruleset);
    else
        r = bfc_parse_file(opts->from_file, &ruleset);
    if (r)
        return bf_err_r(r, "failed to parse the chain(s)");

    r = _bfc_get_chain_from_ruleset(&ruleset, opts->name, &chain, &hookopts);
    if (r)
        return r;

    if (hookopts)
        bf_warn("Hook options are ignored when updating a chain");
    if (!opts->dry_run) {
        r = bf_chain_update(chain);
        if (r == -ENOENT)
            return bf_err_r(r, "chain '%s' not found", chain->name);
        if (r)
            return bf_err_r(r, "unknown error");
    } else {
        bf_info("--dry-run used, chain not updated");
    }

    return r;
}

int bfc_chain_flush(const struct bfc_opts *opts)
{
    int r;

    r = bf_chain_flush(opts->name);
    if (r == -ENOENT)
        return bf_err_r(r, "chain '%s' not found", opts->name);
    if (r)
        return bf_err_r(r, "unknown error");

    return r;
}

int bfc_chain_update_set(const struct bfc_opts *opts)
{
    _free_bf_chain_ struct bf_chain *chain = NULL;
    _free_bf_hookopts_ struct bf_hookopts *hookopts = NULL;
    struct bf_set **owned_add = NULL;   // freed on every path
    struct bf_set **owned_remove = NULL; // freed on every path
    const struct bf_set **to_add = NULL;
    const struct bf_set **to_remove = NULL;
    size_t count = bf_list_size(&opts->set_deltas);
    size_t i = 0;
    int r = 0;

    if (count == 0)
        return bf_err_r(-EINVAL, "no set to update");

    // Fetch the chain once: every set's key format comes from it.
    r = bf_chain_get(opts->name, &chain, &hookopts);
    if (r == -ENOENT)
        return bf_err_r(r, "chain '%s' not found", opts->name);
    if (r)
        return bf_err_r(r, "unknown error");

    owned_add = calloc(count, sizeof(*owned_add));
    owned_remove = calloc(count, sizeof(*owned_remove));
    to_add = calloc(count, sizeof(*to_add));
    to_remove = calloc(count, sizeof(*to_remove));
    if (!owned_add || !owned_remove || !to_add || !to_remove) {
        r = bf_err_r(-ENOMEM, "failed to allocate set deltas");
        goto out;
    }

    bf_list_foreach (&opts->set_deltas, node) {
        const struct bfc_set_delta *delta = bf_list_node_get_data(node);
        const struct bf_set *dest_set;

        if (bf_list_is_empty(&delta->to_add) &&
            bf_list_is_empty(&delta->to_remove)) {
            r = bf_err_r(-EINVAL, "no elements to add or remove for set '%s'",
                         delta->set_name);
            goto out;
        }

        // dest_set only provides the key format of the set to update.
        dest_set = bf_chain_get_set_by_name(chain, delta->set_name);
        if (!dest_set) {
            r = bf_err_r(-ENOENT, "set '%s' does not exist", delta->set_name);
            goto out;
        }

        r = bf_set_new(&owned_add[i], delta->set_name, dest_set->key,
                       dest_set->n_comps);
        if (r) {
            r = bf_err_r(r, "failed to create set");
            goto out;
        }

        bf_list_foreach (&delta->to_add, elem_node) {
            const char *raw_elem = bf_list_node_get_data(elem_node);

            r = bf_set_add_elem_raw(owned_add[i], raw_elem);
            if (r) {
                r = bf_err_r(r, "failed to parse set element '%s'", raw_elem);
                goto out;
            }
        }

        r = bf_set_new(&owned_remove[i], delta->set_name, dest_set->key,
                       dest_set->n_comps);
        if (r) {
            r = bf_err_r(r, "failed to create set");
            goto out;
        }

        bf_list_foreach (&delta->to_remove, elem_node) {
            const char *raw_elem = bf_list_node_get_data(elem_node);

            r = bf_set_add_elem_raw(owned_remove[i], raw_elem);
            if (r) {
                r = bf_err_r(r, "failed to parse set element '%s'", raw_elem);
                goto out;
            }
        }

        to_add[i] = owned_add[i];
        to_remove[i] = owned_remove[i];
        ++i;
    }

    r = bf_chain_update_sets(opts->name, to_add, to_remove, count);
    if (r) {
        r = bf_err_r(r, "failed to update sets in chain '%s'", opts->name);
        goto out;
    }

    bf_list_foreach (&opts->set_deltas, node) {
        const struct bfc_set_delta *delta = bf_list_node_get_data(node);

        bf_info("updated set '%s' in chain '%s'", delta->set_name, opts->name);
    }

out:
    free(to_add);
    free(to_remove);
    for (size_t j = 0; j < count; ++j) {
        bf_set_free(&owned_add[j]);
        bf_set_free(&owned_remove[j]);
    }
    free(owned_add);
    free(owned_remove);

    return r;
}
