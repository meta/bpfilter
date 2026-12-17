/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 */

#pragma once

#include <linux/bpf.h>

#include <stdbool.h>
#include <stdint.h>

#include <bpfilter/core/list.h>
#include <bpfilter/dump.h>
#include <bpfilter/hook.h>
#include <bpfilter/pack.h>

struct bf_lock;

/**
 * BPF link object.
 */
struct bf_link
{
    /** Name of the link. From the kernel perspective, BPF link objects don't
     * have a name like the programs, but this name will be used to pin the
     * link. */
    char name[BPF_OBJ_NAME_LEN];

    /** Hook to which the link is attached. */
    enum bf_hook hook;

    /** Hook options used for the link. */
    struct bf_hookopts *hookopts;

    /** File descriptor of the link, only valid once the link object has been
     * created. */
    int fd;

    /** File descriptor of the extra BPF link object, used to attach Netfilter
     * programs to inet6 path. */
    int fd_extra;
};

/** Name of the pin of a chain's link. An attached chain is restored from
 * this pin. */
#define BF_LINK_PIN_NAME "bf_link"

/** Name of the pin of the IPv6 link of a Netfilter chain. */
#define BF_LINK_EXTRA_PIN_NAME "bf_link_extra"

#define _free_bf_link_ __attribute__((__cleanup__(bf_link_free)))

/**
 * @brief Allocate a new `bf_link` and attach the BPF program to the hook.
 *
 * The BPF link is created immediately: on success, the program is attached to
 * the kernel hook and `*link` owns the resulting file descriptors. On failure,
 * no link is created and the system state is unchanged.
 *
 * @param link `bf_link` object to allocate and initialize. On failure,
 *        this parameter is unchanged. Can't be NULL.
 * @param name Name of the link. Can't be empty or NULL.
 * @param hook Hook to attach the link to.
 * @param hookopts Hook options used to create the link. Each hook will require
 *        specific hook options. On success, `link` will own it. Can't be NULL.
 * @param prog_fd File descriptor of the BPF program to attach.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_link_new(struct bf_link **link, const char *name, enum bf_hook hook,
                struct bf_hookopts **hookopts, int prog_fd);

/**
 * @brief Allocate and initialize a link from the pins of a chain.
 *
 * The link is opened from `bf_link`, and from `bf_link_extra` if this pin
 * exists. Its hook options are the persisted ones, updated with the values
 * the kernel reports.
 *
 * @param link `bf_link` object to allocate and initialize. On failure,
 *        `*link` is unchanged. Can't be NULL.
 * @param dir_fd File descriptor of the directory containing the link's pin.
 *        Must be a valid file descriptor.
 * @param hook Hook of the chain.
 * @param prog_id ID of the BPF program the link must attach.
 * @param hookopts Hook options persisted with the chain. The link takes
 *        ownership of `*hookopts` on success, and sets it to NULL. Can't be
 *        NULL. `*hookopts` can be NULL if `bf_link` doesn't exist.
 * @return 0 on success, or a negative errno value on error. `-ENOENT` if
 *         `bf_link` doesn't exist.
 */
int bf_link_new_from_pin(struct bf_link **link, int dir_fd, enum bf_hook hook,
                         uint32_t prog_id, struct bf_hookopts **hookopts);

/**
 * @brief Deallocate a `bf_link` object.
 *
 * The BPF link's file descriptor contained in `link` is closed and set to
 * `-1`. To prevent the BPF link from being destroy (and the BPF program to be
 * detached from its hook), pin it beforehand.
 *
 * @param link `bf_link` object to cleanup and deallocate. If `*link`
 *        is NULL, this function has no effect. Can't be NULL.
 */
void bf_link_free(struct bf_link **link);

/**
 * @brief Dump the content of a `bf_link` object.
 *
 * @param link `bf_link` object to print. Can't be NULL.
 * @param prefix Prefix to use for the dump. Can't be NULL.
 */
void bf_link_dump(const struct bf_link *link, prefix_t *prefix);

/**
 * @brief Replace the program attached to the link.
 *
 * BPF links allow the program they attach to to be replaced atomically with
 * another program. Netfilter links require the replacement links to be
 * published before the old links are detached.
 *
 * @param link Link to update. Can't be NULL.
 * @param prog_fd File descriptor of the new program to attach to the link.
 * @param lock Lock providing the chain directory containing the link pins.
 *        Must hold a valid `chain_fd`. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure. `-EUCLEAN`
 *         means a Netfilter publication and its rollback both failed. The
 *         original program remains active if the temporary-priority links did
 *         not commit. Otherwise, the new program remains active at the
 *         temporary priority.
 */
int bf_link_update(struct bf_link *link, int prog_fd, struct bf_lock *lock);

/**
 * @brief Pin the link to the system.
 *
 * The link is pinned as `bf_link`, then `bf_link_extra` for the IPv6 link
 * of a Netfilter chain.
 *
 * @param link Link to pin. Can't be NULL.
 * @param lock Lock providing the chain directory file descriptor to pin the
 *        link into. Must hold a valid `chain_fd`. Can't be NULL.
 * @param replace If true, the link replaces the pinned one: each of its
 *        file descriptors is pinned to a temporary name, then renamed over
 *        the existing pin. The first pin is exchanged with its temporary
 *        name, so it can be restored if the second rename fails.
 * @return 0 on success, or a negative errno value on error. `-EUCLEAN` if the
 *         second rename and the rollback both fail, leaving pins that require
 *         manual recovery.
 */
int bf_link_pin(struct bf_link *link, struct bf_lock *lock, bool replace);

/**
 * @brief Unpin the link from the system.
 *
 * Temporary links are detached and removed before the canonical links. If
 * that cleanup fails, the canonical links remain pinned for a retry.
 *
 * @param link Link to unpin. Can't be NULL.
 * @param lock Lock providing the chain directory file descriptor to unpin the
 *        link from. Must hold a valid `chain_fd`. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_link_unpin(struct bf_link *link, struct bf_lock *lock);
