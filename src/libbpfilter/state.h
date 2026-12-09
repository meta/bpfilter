/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#pragma once

#include <stdbool.h>

#include <bpfilter/core/list.h>
#include <bpfilter/pack.h>

struct bf_chain;
struct bf_handle;
struct bf_hookopts;
struct bf_lock;

/**
 * @brief Restore chain and handle from bpffs.
 *
 * The handle is restored from the chain's pinned link, or from its pinned
 * program if the chain is not attached. The chain is read from the context
 * map bound to the program.
 *
 * Both output arguments remain unchanged on failure. On success, the caller
 * owns both outputs. Pins are not modified.
 *
 * @param lock Lock holding the chain directory. Can't be NULL.
 * @param chain Output chain. Can't be NULL.
 * @param handle Output handle. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure. `-ENOENT` if
 *         the directory contains no pinned link or program.
 */
int bf_state_restore(struct bf_lock *lock, struct bf_chain **chain,
                     struct bf_handle **handle);

/**
 * @brief Persist a chain in maps bound to its program.
 *
 * The chain is serialized to the `bf_ctx` map, and its hook options to the
 * `bf_hookopts` map: see `bf_state_persist_hookopts()`. The maps are not
 * pinned. They are bound to the program, which holds them: the chain is
 * restored from the program and replaced together with it.
 *
 * @param chain Chain to persist. Can't be NULL.
 * @param handle Handle of the chain, with a loaded program. Owns the maps on
 *        success. Can't be NULL.
 * @param hookopts Hook options the chain is attached with, or NULL if the
 *        chain is not attached.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_state_persist(const struct bf_chain *chain, struct bf_handle *handle,
                     const struct bf_hookopts *hookopts);

/**
 * @brief Persist the hook options of a chain in a map bound to its program.
 *
 * The kernel doesn't report every hook option of a link, such as the path
 * of a cgroup, so the hook options are persisted when the chain is attached.
 *
 * They have their own map because a chain can be attached after its program
 * is loaded, and the kernel can't unbind a map from a program or resize it:
 * a map that also held the chain would have to be bound a second time, and
 * the program would keep both copies.
 *
 * A program gets at most one `bf_hookopts` map, of a fixed size. If the
 * handle already has one, its content is replaced: a failed
 * `bf_chain_attach()` leaves the map on the program, and the next attach
 * writes it again. The caller must not replace the hook options of a chain
 * with a pinned link.
 *
 * @param handle Handle of the chain, with a loaded program. Owns the map on
 *        success. Can't be NULL.
 * @param hookopts Hook options the chain is attached with. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_state_persist_hookopts(struct bf_handle *handle,
                              const struct bf_hookopts *hookopts);

/**
 * @brief Discover separately owned chains and handles in corresponding lists.
 *
 * Each chain is restored under its own READ lock. The lock is released before
 * the next entry. Staging directories are ignored. Unless `fail_on_error` is
 * true, per-entry failures are logged and skipped, and directory read failures
 * return partial results.
 *
 * @param lock Locked pin directory, without a chain lock. Can't be NULL.
 * @param fail_on_error Return on the first discovery failure instead of
 *        skipping it.
 * @param chains Output owning list of chains. Can't be NULL. Its nodes match
 *        the nodes in `handles` in order. Unchanged on failure.
 * @param handles Output owning list of handles. Can't be NULL. Unchanged on
 *        failure.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_state_discover(struct bf_lock *lock, bool fail_on_error,
                      bf_list **chains, bf_list **handles);
