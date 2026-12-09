/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#pragma once

#include <linux/bpf.h>

#include <stdbool.h>

#include <bpfilter/core/list.h>
#include <bpfilter/dump.h>
#include <bpfilter/hook.h>
#include <bpfilter/pack.h>

struct bf_chain;
struct bf_link;
struct bf_lock;
struct bf_map;
struct bf_counter;

/**
 * @file handle.h
 *
 * @ref bf_handle is used to manage BPF object references (program fd, link,
 * maps) separately from the bytecode generation context. This allows the
 * bytecode generator (bf_codegen) to be discarded after generation while
 * keeping the BPF objects alive.
 */

#define BF_PROG_NAME "bf_prog"

/**
 * BPF object handle.
 *
 * Holds references to BPF objects (program fd, link, maps) that need to
 * persist after bytecode generation is complete.
 */
struct bf_handle
{
    /** BPF program name, used as filename when pinning. */
    char prog_name[BPF_OBJ_NAME_LEN];

    /** File descriptor of the loaded BPF program. -1 if not loaded. */
    int prog_fd;

    /** Link attaching the program to a hook. NULL if not attached. */
    struct bf_link *link;

    /** Counters map. NULL if not created. */
    struct bf_map *cmap;

    /** Printer map. NULL if not created. */
    struct bf_map *pmap;

    /** Log map. NULL if not created. */
    struct bf_map *lmap;

    /** Per-rule state map. Single-entry array; value holds one `bf_rule_state`
     * per rule. NULL if the chain has no logging rules. */
    struct bf_map *smap;

    /** Context map, holding the serialized chain. It's bound to the program,
     * so it lives as long as the program and is found from it. NULL until
     * the chain is persisted. */
    struct bf_map *ctx;

    /** Hook options map, holding the serialized hook options of an attached
     * chain. It's bound to the program when the chain is attached, as the
     * kernel doesn't report every hook option of a link. NULL if the chain
     * is not attached. */
    struct bf_map *hookopts;

    /** List of set maps. Contains at most one map for each unique key
     * format. */
    bf_list sets;
};

#define _free_bf_handle_ __attribute__((__cleanup__(bf_handle_free)))

/**
 * @brief Allocate and initialize a new bf_handle object.
 *
 * @param handle `bf_handle` object to allocate and initialize. Can't be NULL.
 * @param prog_name Name of the BPF program. Used as filename when pinning.
 *        Can't be NULL or empty.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_handle_new(struct bf_handle **handle, const char *prog_name);

/**
 * @brief Allocate and initialize a handle from the pins of a chain.
 *
 * An attached chain only pins its link, a chain that isn't attached only
 * pins its program. The program is found from the pinned link if there is
 * one, from its own pin otherwise. The maps are the ones the program holds:
 * the maps its bytecode uses, and the context and hook options maps bound
 * to it.
 *
 * The link is not restored, as the hook options can't be read without the
 * chain's hook: see `bf_handle_restore_link()`.
 *
 * @param handle `bf_handle` object to allocate and initialize. On failure,
 *        `*handle` is unchanged. Can't be NULL.
 * @param lock Lock providing the chain directory file descriptor to restore
 *        the handle from. Must hold a valid `chain_fd`. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure. `-ENOENT` if
 *         the directory contains no pinned link or program.
 */
int bf_handle_new_from_pin(struct bf_handle **handle, struct bf_lock *lock);

/**
 * @brief Restore the link of a handle from the pins of a chain.
 *
 * @param handle Handle created by `bf_handle_new_from_pin()`. Can't be NULL.
 * @param lock Lock providing the chain directory file descriptor to restore
 *        the link from. Must hold a valid `chain_fd`. Can't be NULL.
 * @param hook Hook of the chain.
 * @param hookopts Hook options persisted with the chain. The link takes
 *        ownership of `*hookopts` on success, and sets it to NULL. Can't be
 *        NULL. `*hookopts` is NULL if the chain is not attached.
 * @return 0 on success, including if the chain is not attached, or a
 *         negative errno value on failure.
 */
int bf_handle_restore_link(struct bf_handle *handle, struct bf_lock *lock,
                           enum bf_hook hook, struct bf_hookopts **hookopts);

/**
 * @brief Free a `bf_handle` object.
 *
 * Closes all file descriptors and frees all owned objects. If the BPF objects
 * are pinned, they will survive the close.
 *
 * @param handle `bf_handle` object to free. If `*handle` is NULL, this function
 *        has no effect. Can't be NULL.
 */
void bf_handle_free(struct bf_handle **handle);

/**
 * @brief Dump the content of a `bf_handle` object.
 *
 * @param handle `bf_handle` object to dump. Can't be NULL.
 * @param prefix Prefix to use for the dump. Can't be NULL.
 */
void bf_handle_dump(const struct bf_handle *handle, prefix_t *prefix);

/**
 * @brief Pin the object a chain is restored from.
 *
 * The link is pinned if the handle is attached, the program otherwise. The
 * maps are never pinned.
 *
 * @param handle Handle to pin. Can't be NULL.
 * @param lock Lock providing the chain directory file descriptor to pin the
 *        objects into. Must hold a valid `chain_fd`. Can't be NULL.
 * @param replace If true, the object atomically replaces the pinned one:
 *        it is pinned to a temporary name, then renamed.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_handle_pin(struct bf_handle *handle, struct bf_lock *lock, bool replace);

/**
 * @brief Unpin the BPF objects from the filesystem.
 *
 * Unpins all BPF objects from the chain directory. Temporary objects are
 * removed before the canonical object. If cleanup fails, the canonical object
 * remains pinned for a retry.
 *
 * @param handle Handle containing the BPF objects to unpin. Can't be NULL.
 * @param lock Lock providing the chain directory file descriptor. Must hold a
 *        valid `chain_fd`. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_handle_unpin(struct bf_handle *handle, struct bf_lock *lock);

/**
 * @brief Get a counter value from the handle's counters map.
 *
 * @param handle Handle to get the counter from. Can't be NULL.
 * @param counter_idx Index of the counter to get.
 * @param counter Counter structure to fill with the values. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_handle_get_counter(const struct bf_handle *handle, uint32_t counter_idx,
                          struct bf_counter *counter);

/**
 * @brief Set a counter value in the handle's counters map.
 *
 * Writes `counter` into the per-CPU map at `counter_idx` by placing the
 * value in CPU 0's slot and zeroing all other slots.
 *
 * @param handle Handle to write the counter to. Can't be NULL.
 * @param counter_idx Index of the counter to set.
 * @param counter Counter value to write. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_handle_set_counter(struct bf_handle *handle, uint32_t counter_idx,
                          const struct bf_counter *counter);

/**
 * @brief Attach the BPF program to a hook.
 *
 * Creates a `bf_link` to attach the program to the specified hook.
 *
 * @param handle Handle containing the loaded BPF program. Can't be NULL.
 * @param hook Hook to attach the program to.
 * @param hookopts Hook-specific options. Can't be NULL. Ownership is taken.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_handle_attach(struct bf_handle *handle, enum bf_hook hook,
                     struct bf_hookopts **hookopts);

/**
 * @brief Detach the program from its hook.
 *
 * Frees the link object, which detaches the program from the hook.
 *
 * @param handle Handle to detach. Can't be NULL.
 */
void bf_handle_detach(struct bf_handle *handle);

/**
 * @brief Unload the BPF program and destroy all BPF objects.
 *
 * Closes all file descriptors and frees all BPF objects. After this call,
 * the handle is empty but still valid.
 *
 * @param handle Handle to unload. Can't be NULL.
 */
void bf_handle_unload(struct bf_handle *handle);

/**
 * @brief Read kernel counters into a destination chain.
 *
 * Only rules with counters enabled are refreshed. Chain counters are always
 * refreshed. On failure, the destination may be partially updated.
 *
 * @param handle Source BPF handle. Can't be NULL.
 * @param chain Destination chain matching the handle. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_handle_load_counters(const struct bf_handle *handle,
                            struct bf_chain *chain);

/**
 * @brief Transfer rule and chain counters between loaded handles.
 *
 * @param src Source handle. Can't be NULL.
 * @param dst Destination handle with zeroed counters. Can't be NULL.
 * @param n_rules Number of rules, shared by both chains.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_handle_copy_counters(const struct bf_handle *src, struct bf_handle *dst,
                            size_t n_rules);
