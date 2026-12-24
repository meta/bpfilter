/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpfilter/bpfilter.h>
#include <bpfilter/ctx.h>

#include "bpfilter/bpf.h"
#include "bpfilter/chain.h"
#include "bpfilter/core/list.h"
#include "bpfilter/counter.h"
#include "bpfilter/helper.h"
#include "bpfilter/hook.h"
#include "bpfilter/logger.h"
#include "bpfilter/set.h"
#include "cgen/codegen.h"
#include "cgen/handle.h"
#include "cgen/prog/link.h"
#include "cgen/prog/map.h"
#include "core/lock.h"
#include "state.h"

static int copy_hookopts(struct bf_hookopts **dest,
                         const struct bf_hookopts *src)
{
    struct bf_hookopts *copy;

    copy = bf_memdup(src, sizeof(*src));
    if (!copy)
        return -ENOMEM;

    if (src->cgpath) {
        copy->cgpath = strdup(src->cgpath);
        if (!copy->cgpath) {
            free(copy);
            return -ENOMEM;
        }
    }

    *dest = copy;

    return 0;
}

static int _bf_chain_unload(struct bf_handle *handle, struct bf_lock *lock)
{
    int r;

    // The lock cleanup removes an empty chain directory under a WRITE lock.
    r = bf_handle_unpin(handle, lock);
    if (r)
        return r;

    bf_handle_unload(handle);

    return 0;
}

/**
 * @brief Unload every chain currently pinned in the pin directory.
 *
 * The caller must already hold a `BF_LOCK_WRITE` lock on the pin directory
 * (typically via `bf_lock_init(BF_LOCK_WRITE)`). For each chain entry, a
 * per-chain `BF_LOCK_WRITE` lock is acquired (so the chain dir is removed
 * by `bf_lock_release_chain` after unload).
 *
 * @param lock Lock holding the pin directory. Can't be NULL.
 * @param fail_on_error Return immediately on the first failure. Otherwise,
 *        continue unloading restorable chains and return the first unload or
 *        locking failure after processing them.
 * @return 0 on success, or a negative errno value on failure.
 */
static int _bf_ruleset_flush(struct bf_lock *lock, bool fail_on_error)
{
    _free_bf_list_ bf_list *chains = NULL;
    _free_bf_list_ bf_list *handles = NULL;
    struct bf_list_node *handle_node;
    int first_error = 0;
    int r;

    assert(lock);

    r = bf_state_discover(lock, fail_on_error, &chains, &handles);
    if (r)
        return bf_err_r(r, "failed to discover chains during flush");

    handle_node = bf_list_get_head(handles);
    bf_list_foreach (chains, chain_node) {
        struct bf_chain *chain = bf_list_node_get_data(chain_node);
        struct bf_handle *handle = bf_list_node_get_data(handle_node);

        handle_node = bf_list_node_next(handle_node);
        r = bf_lock_acquire_chain(lock, chain->name, BF_LOCK_WRITE, false);
        if (r) {
            if (fail_on_error) {
                return bf_err_r(
                    r,
                    "failed to acquire WRITE lock on chain '%s' during flush",
                    chain->name);
            }
            bf_warn_r(
                r,
                "failed to acquire WRITE lock on chain '%s' during flush, skipping",
                chain->name);
            if (!first_error)
                first_error = r;
            continue;
        }

        r = _bf_chain_unload(handle, lock);
        bf_lock_release_chain(lock);
        if (r) {
            if (fail_on_error) {
                return bf_err_r(r, "failed to unload chain '%s' during flush",
                                chain->name);
            }
            bf_warn_r(r, "failed to unload chain '%s' during flush, skipping",
                      chain->name);
            if (!first_error)
                first_error = r;
        }
    }

    return first_error;
}

int bf_ruleset_get(bf_list *chains, bf_list *hookopts)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_list_ bf_list *restored_chains = NULL;
    _free_bf_list_ bf_list *handles = NULL;
    _clean_bf_list_ bf_list _chains = bf_list_default_from(*chains);
    _clean_bf_list_ bf_list _hookopts = bf_list_default_from(*hookopts);
    struct bf_list_node *handle_node;
    int r;

    r = bf_lock_init(&lock, BF_LOCK_READ);
    if (r)
        return bf_err_r(r, "failed to acquire READ lock for ruleset get");

    r = bf_state_discover(&lock, false, &restored_chains, &handles);
    if (r)
        return bf_err_r(r, "failed to discover chains");

    handle_node = bf_list_get_head(handles);
    bf_list_foreach (restored_chains, chain_node) {
        _free_bf_chain_ struct bf_chain *chain =
            bf_list_node_take_data(chain_node);
        struct bf_handle *handle = bf_list_node_get_data(handle_node);
        _free_bf_hookopts_ struct bf_hookopts *hookopts_copy = NULL;

        handle_node = bf_list_node_next(handle_node);
        r = bf_handle_load_counters(handle, chain);
        if (r)
            return bf_err_r(r, "failed to read counters for '%s'", chain->name);

        r = bf_list_push(&_chains, (void **)&chain);
        if (r)
            return r;

        if (handle->link && handle->link->hookopts) {
            r = copy_hookopts(&hookopts_copy, handle->link->hookopts);
            if (r)
                return bf_err_r(r, "failed to copy hookopts");
        }
        r = bf_list_add_tail(&_hookopts, hookopts_copy);
        if (r)
            return r;
        TAKE_PTR(hookopts_copy);
    }

    *chains = bf_list_move(&_chains);
    *hookopts = bf_list_move(&_hookopts);

    return 0;
}

int bf_ruleset_set(bf_list *chains, bf_list *hookopts)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _clean_bf_list_ bf_list published_handles =
        bf_list_default(bf_handle_free, NULL);
    struct bf_list_node *chain_node = bf_list_get_head(chains);
    struct bf_list_node *hookopts_node = bf_list_get_head(hookopts);
    int r;

    if (bf_list_size(chains) != bf_list_size(hookopts))
        return -EINVAL;

    while (chain_node && hookopts_node) {
        const struct bf_chain *chain = bf_list_node_get_data(chain_node);
        const struct bf_hookopts *node_hookopts =
            bf_list_node_get_data(hookopts_node);

        if (node_hookopts) {
            r = bf_hookopts_validate(node_hookopts, chain->hook);
            if (r)
                return bf_err_r(r, "invalid hook options for chain '%s'",
                                chain->name);
        }

        chain_node = bf_list_node_next(chain_node);
        hookopts_node = bf_list_node_next(hookopts_node);
    }

    chain_node = bf_list_get_head(chains);
    hookopts_node = bf_list_get_head(hookopts);

    r = bf_lock_init(&lock, BF_LOCK_WRITE);
    if (r)
        return bf_err_r(r, "failed to acquire WRITE lock for ruleset set");

    r = _bf_ruleset_flush(&lock, true);
    if (r)
        return r;

    while (chain_node && hookopts_node) {
        _free_bf_handle_ struct bf_handle *handle = NULL;
        _free_bf_codegen_ struct bf_codegen *codegen = NULL;
        _free_bf_hookopts_ struct bf_hookopts *hookopts_copy = NULL;
        struct bf_chain *chain = bf_list_node_get_data(chain_node);
        const struct bf_hookopts *node_hookopts =
            bf_list_node_get_data(hookopts_node);

        if (node_hookopts) {
            r = copy_hookopts(&hookopts_copy, node_hookopts);
            if (r)
                goto err_load;
        }

        r = bf_handle_new(&handle, BF_PROG_NAME);
        if (r)
            goto err_load;

        r = bf_lock_acquire_chain(&lock, chain->name, BF_LOCK_WRITE, true);
        if (r) {
            bf_err_r(r, "failed to acquire WRITE lock on chain '%s'",
                     chain->name);
            goto err_load;
        }

        r = bf_codegen_new(&codegen, chain, handle);
        if (r)
            goto err_release;

        r = bf_codegen_generate(codegen);
        if (r)
            goto err_release;

        r = bf_codegen_load(codegen);
        if (r)
            goto err_release;

        if (hookopts_copy) {
            r = bf_handle_attach(handle, chain->hook, &hookopts_copy);
            if (r)
                goto err_release;
        }

        r = bf_state_persist(chain, handle,
                             handle->link ? handle->link->hookopts : NULL);
        if (r)
            goto err_release;

        r = bf_handle_pin(handle, &lock, false);
        if (r)
            goto err_release;

        /* The pin keeps the program and maps alive. Retain only the link
         * descriptors needed to undo an attachment if a later chain fails. */
        {
            struct bf_link *link = TAKE_PTR(handle->link);

            bf_handle_unload(handle);
            handle->link = link;
        }

        r = bf_list_push(&published_handles, (void **)&handle);
        if (r) {
            int cleanup_r = _bf_chain_unload(handle, &lock);

            if (cleanup_r)
                bf_warn_r(cleanup_r, "failed to roll back chain '%s'",
                          chain->name);
            goto err_release;
        }

        bf_lock_release_chain(&lock);
        chain_node = bf_list_node_next(chain_node);
        hookopts_node = bf_list_node_next(hookopts_node);
        continue;

err_release:
        bf_err_r(r, "failed to set chain '%s'", chain->name);
        bf_lock_release_chain(&lock);
        goto err_load;
    }

    return 0;

err_load:
    chain_node = bf_list_get_head(chains);
    bf_list_foreach (&published_handles, handle_node) {
        struct bf_chain *chain = bf_list_node_get_data(chain_node);
        struct bf_handle *handle = bf_list_node_get_data(handle_node);
        int cleanup_r;

        cleanup_r =
            bf_lock_acquire_chain(&lock, chain->name, BF_LOCK_WRITE, false);
        if (cleanup_r) {
            bf_warn_r(
                cleanup_r,
                "failed to acquire WRITE lock on chain '%s' during rollback",
                chain->name);
        } else {
            cleanup_r = _bf_chain_unload(handle, &lock);
            if (cleanup_r) {
                bf_warn_r(cleanup_r, "failed to roll back chain '%s'",
                          chain->name);
            }
            bf_lock_release_chain(&lock);
        }

        chain_node = bf_list_node_next(chain_node);
    }
    return r;
}

int bf_ruleset_flush(void)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    int r;

    r = bf_lock_init(&lock, BF_LOCK_WRITE);
    if (r)
        return bf_err_r(r, "failed to acquire WRITE lock for ruleset flush");

    return _bf_ruleset_flush(&lock, false);
}

int bf_chain_set(struct bf_chain *chain, struct bf_hookopts *hookopts)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_chain_ struct bf_chain *old_chain = NULL;
    _free_bf_handle_ struct bf_handle *old_handle = NULL;
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _free_bf_codegen_ struct bf_codegen *codegen = NULL;
    _free_bf_hookopts_ struct bf_hookopts *hookopts_copy = NULL;
    int r;

    assert(chain);

    if (hookopts) {
        r = bf_hookopts_validate(hookopts, chain->hook);
        if (r)
            return bf_err_r(r, "invalid hook options for chain '%s'",
                            chain->name);
    }

    /* bf_chain_set is a namespace mutator: the previous chain (if any) is
     * destroyed and a fresh one is published under the same name. Take
     * pindir WRITE for the whole operation so the flush-then-load
     * sequence is atomic w.r.t. every other libbpfilter caller. */
    r = bf_lock_init(&lock, BF_LOCK_WRITE);
    if (r)
        return r;

    /* Unload any pre-existing chain under this name, and remove its pindir
     * entry so stage-and-rename can publish the new one. */
    r = bf_lock_acquire_chain(&lock, chain->name, BF_LOCK_WRITE, false);
    if (r == 0) {
        r = bf_state_restore(&lock, &old_chain, &old_handle);
        if (r && r != -ENOENT) {
            bf_lock_release_chain(&lock);
            return r;
        }
        if (old_handle) {
            r = _bf_chain_unload(old_handle, &lock);
            if (r) {
                bf_lock_release_chain(&lock);
                return r;
            }
        }

        /* Release drops the chain flock and (because we held WRITE)
         * removes the now-empty chain dir. */
        bf_lock_release_chain(&lock);
    } else if (r != -ENOENT) {
        return r;
    }

    if (hookopts) {
        r = copy_hookopts(&hookopts_copy, hookopts);
        if (r)
            return r;
    }

    r = bf_handle_new(&handle, BF_PROG_NAME);
    if (r)
        return r;

    /* Create the new chain dir via stage-and-rename (I3). */
    r = bf_lock_acquire_chain(&lock, chain->name, BF_LOCK_WRITE, true);
    if (r)
        return r;

    r = bf_codegen_new(&codegen, chain, handle);
    if (r)
        return r;

    r = bf_codegen_generate(codegen);
    if (r)
        return bf_err_r(r, "failed to generate bytecode");

    r = bf_codegen_load(codegen);
    if (r)
        return bf_err_r(r, "failed to load the chain");

    if (hookopts_copy) {
        r = bf_handle_attach(handle, chain->hook, &hookopts_copy);
        if (r)
            return bf_err_r(r, "failed to load and attach the chain");
    }

    r = bf_state_persist(chain, handle,
                         handle->link ? handle->link->hookopts : NULL);
    if (r)
        return bf_err_r(r, "failed to persist chain '%s'", chain->name);

    // The chain exists once the object it's restored from is pinned.
    r = bf_handle_pin(handle, &lock, false);
    if (r)
        return r;

    return 0;
}

int bf_chain_get(const char *name, struct bf_chain **chain,
                 struct bf_hookopts **hookopts)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_chain_ struct bf_chain *_chain = NULL;
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _free_bf_hookopts_ struct bf_hookopts *_hookopts = NULL;
    int r;

    assert(name);
    assert(chain);
    assert(hookopts);

    r = bf_lock_init_for_chain(&lock, name, BF_LOCK_READ, BF_LOCK_READ, false);
    if (r)
        return r;

    r = bf_state_restore(&lock, &_chain, &handle);
    if (r)
        return r;

    r = bf_handle_load_counters(handle, _chain);
    if (r)
        return bf_err_r(r, "failed to load counters for '%s'", _chain->name);

    if (handle->link && handle->link->hookopts) {
        r = copy_hookopts(&_hookopts, handle->link->hookopts);
        if (r)
            return r;
    }

    *chain = TAKE_PTR(_chain);
    *hookopts = TAKE_PTR(_hookopts);

    return 0;
}

int bf_chain_prog_fd(const char *name)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_chain_ struct bf_chain *chain = NULL;
    _free_bf_handle_ struct bf_handle *handle = NULL;
    int r;

    assert(name);

    r = bf_lock_init_for_chain(&lock, name, BF_LOCK_READ, BF_LOCK_READ, false);
    if (r)
        return r;

    r = bf_state_restore(&lock, &chain, &handle);
    if (r)
        return r;

    if (handle->prog_fd == -1)
        return bf_err_r(-ENODEV, "chain '%s' has no loaded program", name);

    return dup(handle->prog_fd);
}

int bf_chain_logs_fd(const char *name)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_chain_ struct bf_chain *chain = NULL;
    _free_bf_handle_ struct bf_handle *handle = NULL;
    int r;

    assert(name);

    r = bf_lock_init_for_chain(&lock, name, BF_LOCK_READ, BF_LOCK_READ, false);
    if (r)
        return r;

    r = bf_state_restore(&lock, &chain, &handle);
    if (r)
        return r;

    if (!handle->lmap)
        return bf_err_r(-ENOENT, "chain '%s' has no logs buffer", name);

    return dup(handle->lmap->fd);
}

int bf_chain_load(struct bf_chain *chain)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _free_bf_codegen_ struct bf_codegen *codegen = NULL;
    int r;

    assert(chain);

    /* chain_load is a namespace mutator: pindir WRITE + chain WRITE on the
     * staged inode. Stage-and-rename (I3) returns `-EEXIST` if another
     * creator already claimed the name, which replaces the former
     * check-then-create sequence atomically. */
    r = bf_lock_init_for_chain(&lock, chain->name, BF_LOCK_WRITE, BF_LOCK_WRITE,
                               true);
    if (r)
        return r;

    r = bf_handle_new(&handle, BF_PROG_NAME);
    if (r)
        return r;

    r = bf_codegen_new(&codegen, chain, handle);
    if (r)
        return r;

    r = bf_codegen_generate(codegen);
    if (r)
        return bf_err_r(r, "failed to generate bytecode");

    r = bf_codegen_load(codegen);
    if (r)
        return bf_err_r(r, "failed to load the chain");

    r = bf_state_persist(chain, handle,
                         handle->link ? handle->link->hookopts : NULL);
    if (r)
        return bf_err_r(r, "failed to persist chain '%s'", chain->name);

    // The chain exists once the object it's restored from is pinned.
    r = bf_handle_pin(handle, &lock, false);
    if (r)
        return r;

    bf_info("chain '%s' loaded", chain->name);

    if (bf_log_get_level() == BF_LOG_DBG) {
        bf_chain_dump(chain, EMPTY_PREFIX);
        bf_handle_dump(handle, EMPTY_PREFIX);
    }

    return 0;
}

int bf_chain_attach(const char *name, const struct bf_hookopts *hookopts)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_chain_ struct bf_chain *chain = NULL;
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _free_bf_hookopts_ struct bf_hookopts *hookopts_copy = NULL;
    int r;

    assert(name);
    assert(hookopts);

    r = bf_lock_init_for_chain(&lock, name, BF_LOCK_READ, BF_LOCK_WRITE, false);
    if (r)
        return r;

    r = bf_state_restore(&lock, &chain, &handle);
    if (r)
        return r;

    if (handle->link)
        return bf_err_r(-EBUSY, "chain '%s' is already linked to a hook", name);

    r = bf_hookopts_validate(hookopts, chain->hook);
    if (r)
        return bf_err_r(r, "failed to validate hook options");

    r = copy_hookopts(&hookopts_copy, hookopts);
    if (r)
        return r;

    bf_info("attaching %s to %s", chain->name, bf_hook_to_str(chain->hook));
    bf_hookopts_dump(hookopts_copy, EMPTY_PREFIX);

    r = bf_handle_attach(handle, chain->hook, &hookopts_copy);
    if (r)
        return bf_err_r(r, "failed to attach chain '%s'", name);

    // The kernel doesn't report every hook option of the link
    r = bf_state_persist_hookopts(handle, handle->link->hookopts);
    if (r) {
        bf_handle_detach(handle);
        return bf_err_r(r, "failed to persist chain '%s'", name);
    }

    // The chain is restored from its link from now on, not from its program.
    r = bf_handle_pin(handle, &lock, false);
    if (r) {
        bf_handle_detach(handle);
        return r;
    }

    if (unlinkat(lock.chain_fd, handle->prog_name, 0) < 0)
        bf_warn_r(errno, "failed to unlink the BPF program, ignoring");

    return 0;
}

/* The caller holds the chain WRITE lock and owns both chains and old_handle. */
static int _bf_chain_update(struct bf_lock *lock, struct bf_handle *old_handle,
                            struct bf_chain *chain,
                            const struct bf_set *changed_set)
{
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _free_bf_codegen_ struct bf_codegen *codegen = NULL;
    int r;

    assert(lock);
    assert(old_handle);
    assert(chain);

    r = bf_handle_new(&handle, BF_PROG_NAME);
    if (r)
        return r;

    r = bf_codegen_new(&codegen, chain, handle);
    if (r)
        return bf_err_r(r, "failed to create a generation context");

    /* A set update only changes the map of the changed set: the new program
     * shares the other maps with the program it replaces. The installed
     * chain keeps its own map for the changed set, so it's not modified. */
    if (changed_set) {
        codegen->old_handle = old_handle;
        codegen->changed_set = changed_set;
    }

    r = bf_codegen_generate(codegen);
    if (r)
        return bf_err_r(r, "failed to generate replacement bytecode");

    r = bf_codegen_load(codegen);
    if (r)
        return bf_err_r(r, "failed to load new program");

    /* A program only holds the maps its bytecode uses, and a chain whose
     * logging rules are all disabled generates no bytecode for its log and
     * state maps. Bind them to the program, so a set update that disables
     * these rules keeps the maps, the readers of the log map, and the
     * rate-limit state. Binding a map the program already uses does nothing. */
    if (handle->lmap) {
        r = bf_bpf_prog_bind_map(handle->prog_fd, handle->lmap->fd);
        if (r)
            return bf_err_r(r, "failed to bind the log map to the program");
    }

    if (handle->smap) {
        r = bf_bpf_prog_bind_map(handle->prog_fd, handle->smap->fd);
        if (r)
            return bf_err_r(r, "failed to bind the state map to the program");
    }

    /* A set update reuses every unchanged set map. A disabled rule generates
     * no bytecode for its maps, so bind them to keep them available for the
     * next update. */
    if (changed_set) {
        bf_list_foreach (&handle->sets, map_node) {
            const struct bf_map *map = bf_list_node_get_data(map_node);

            r = bf_bpf_prog_bind_map(handle->prog_fd, map->fd);
            if (r) {
                return bf_err_r(r, "failed to bind set map '%s' to the program",
                                map->name);
            }
        }
    }

    r = bf_state_persist(chain, handle,
                         old_handle->link ? old_handle->link->hookopts : NULL);
    if (r)
        return bf_err_r(r, "failed to persist chain '%s'", chain->name);

    /* Publication starts here. Nothing the installed chain uses has been
     * modified: until now, a failure only discards the new objects. */
    if (!old_handle->link)
        return bf_handle_pin(handle, lock, true);

    r = bf_link_update(old_handle->link, handle->prog_fd, lock);
    if (r)
        return bf_err_r(r, "failed to update link with new program");

    /* The pinned link now attaches the new program, which holds the new
     * chain: the update is complete. A Netfilter link can't be updated, so
     * bf_link_update() already replaced its pinned links. */
    if (bf_hook_to_flavor(chain->hook) != BF_FLAVOR_NF)
        return 0;

    bf_swap(handle->link, old_handle->link);

    return 0;
}

int bf_chain_update(const struct bf_chain *chain)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_chain_ struct bf_chain *old_chain = NULL;
    _free_bf_handle_ struct bf_handle *old_handle = NULL;
    int r;

    assert(chain);

    r = bf_lock_init_for_chain(&lock, chain->name, BF_LOCK_READ, BF_LOCK_WRITE,
                               false);
    if (r)
        return r;

    r = bf_state_restore(&lock, &old_chain, &old_handle);
    if (r)
        return r;

    if (chain->hook != old_chain->hook) {
        return bf_err_r(
            -EINVAL,
            "can't update chain '%s': hook %s doesn't match the existing hook %s",
            chain->name, bf_hook_to_str(chain->hook),
            bf_hook_to_str(old_chain->hook));
    }

    // Code generation updates the chain's derived state in place.
    return _bf_chain_update(&lock, old_handle, (struct bf_chain *)chain, NULL);
}

int bf_chain_update_set(const char *name, const struct bf_set *to_add,
                        const struct bf_set *to_remove)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_chain_ struct bf_chain *chain = NULL;
    _free_bf_handle_ struct bf_handle *old_handle = NULL;
    int r;

    assert(name);
    assert(to_add);
    assert(to_remove);

    if (!bf_streq(to_add->name, to_remove->name))
        return bf_err_r(-EINVAL, "to_add->name must match to_remove->name");

    r = bf_lock_init_for_chain(&lock, name, BF_LOCK_READ, BF_LOCK_WRITE, false);
    if (r)
        return r;

    r = bf_state_restore(&lock, &chain, &old_handle);
    if (r)
        return r;

    // The restored chain is private to this call: edit it in place.
    r = bf_chain_apply_set_delta(chain, to_add->name, to_add, to_remove);
    if (r)
        return r;

    return _bf_chain_update(&lock, old_handle, chain,
                            bf_chain_get_set_by_name(chain, to_add->name));
}

int bf_chain_flush(const char *name)
{
    _clean_bf_lock_ struct bf_lock lock = bf_lock_default();
    _free_bf_chain_ struct bf_chain *chain = NULL;
    _free_bf_handle_ struct bf_handle *handle = NULL;
    int r;

    assert(name);

    /* chain_flush removes the chain dir from the pindir namespace, so it
     * needs pindir WRITE (I2). */
    r = bf_lock_init_for_chain(&lock, name, BF_LOCK_WRITE, BF_LOCK_WRITE,
                               false);
    if (r)
        return r;

    r = bf_state_restore(&lock, &chain, &handle);
    if (r)
        return r;

    return _bf_chain_unload(handle, &lock);
}
