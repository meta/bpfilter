/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 */

#pragma once

#include <linux/bpf.h>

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
 * @brief Allocate and initialize a new link from serialized data.
 *
 * @param link `bf_link` object to allocate and initialize from serialized data.
 *        On failure, `*link` is unchanged. Can't be NULL.
 * @param dir_fd File descriptor of the directory containing the link's pin.
 *        Must be a valid file descriptor.
 * @param prog_id ID of the BPF program the link must attach.
 * @param node Node containing the serialized link. Can't be NULL.
 * @return 0 on success, or a negative errno value on error.
 */
int bf_link_new_from_pack(struct bf_link **link, int dir_fd, uint32_t prog_id,
                          bf_rpack_node_t node);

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
 * @brief Serialize a link.
 *
 * @param link Link to serialize. Can't be NULL.
 * @param pack `bf_wpack_t` object to serialize the link into. Can't be NULL.
 * @return 0 on success, or a negative error value on failure.
 */
int bf_link_pack(const struct bf_link *link, bf_wpack_t *pack);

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
 * BPF link allows for the program they attach to, to be replaced atomically
 * with another program.
 *
 * @param link Link to update. Can't be NULL.
 * @param prog_fd File descriptor of the new program to attach to the link.
 * @return 0 on success, or a negative errno value on failure.
 */
int bf_link_update(struct bf_link *link, int prog_fd);

/**
 * @brief Pin the link to the system.
 *
 * @param link Link to pin. Can't be NULL.
 * @param lock Lock providing the chain directory file descriptor to pin the
 *        link into. Must hold a valid `chain_fd`. Can't be NULL.
 * @return 0 on success, or a negative errno value on error.
 */
int bf_link_pin(struct bf_link *link, struct bf_lock *lock);

/**
 * @brief Unpin the link from the system.
 *
 * @param link Link to unpin.
 * @param lock Lock providing the chain directory file descriptor to unpin the
 *        link from. Must hold a valid `chain_fd`. Can't be NULL.
 */
void bf_link_unpin(struct bf_link *link, struct bf_lock *lock);
