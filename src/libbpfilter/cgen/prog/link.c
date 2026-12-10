// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 */

#include "cgen/prog/link.h"

#include <linux/bpf.h>
#include <linux/if_link.h>

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include <bpfilter/bpf.h>
#include <bpfilter/dump.h>
#include <bpfilter/flavor.h>
#include <bpfilter/helper.h>
#include <bpfilter/hook.h>
#include <bpfilter/logger.h>
#include <bpfilter/pack.h>

#include "core/lock.h"

/* Temporary names used to replace the pinned links. Only a Netfilter chain
 * replaces its links on update: the other chains update the link they keep. */
#define _BF_LINK_TMP_PIN_NAME BF_LINK_PIN_NAME "_tmp"
#define _BF_LINK_EXTRA_TMP_PIN_NAME BF_LINK_EXTRA_PIN_NAME "_tmp"

/// Number of priorities tried to attach a Netfilter program temporarily.
#define _BF_LINK_NF_TMP_PRIORITIES 16

static int _bf_link_try_attach_xdp(int prog_fd, int ifindex, enum bf_hook hook);

/**
 * @brief Attach a Netfilter program to the IPv4 and IPv6 families.
 *
 * @param prog_fd File descriptor of the BPF program to attach.
 * @param hook Hook to attach the program to.
 * @param priority Netfilter priority of both links.
 * @param inet_fd On success, file descriptor of the IPv4 link. Unchanged on
 *        failure. Can't be NULL.
 * @param inet6_fd On success, file descriptor of the IPv6 link. Unchanged on
 *        failure. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure. `-EBUSY` if a
 *         BPF program is already attached to the hook with this priority.
 */
static int _bf_link_attach_nf(int prog_fd, enum bf_hook hook, int priority,
                              int *inet_fd, int *inet6_fd)
{
    _cleanup_close_ int _inet_fd = -1;
    int r;

    assert(inet_fd);
    assert(inet6_fd);

    r = bf_bpf_link_create(prog_fd, 0, hook, 0, PF_INET, priority);
    if (r < 0)
        return r;
    _inet_fd = r;

    r = bf_bpf_link_create(prog_fd, 0, hook, 0, PF_INET6, priority);
    if (r < 0)
        return r;

    *inet_fd = TAKE_FD(_inet_fd);
    *inet6_fd = r;

    return 0;
}

int bf_link_new(struct bf_link **link, const char *name, enum bf_hook hook,
                struct bf_hookopts **hookopts, int prog_fd)
{
    _free_bf_link_ struct bf_link *_link = NULL;
    _cleanup_close_ int fd = -1;
    _cleanup_close_ int fd_extra = -1;
    _cleanup_close_ int cgroup_fd = -1;
    struct bf_hookopts *_hookopts = NULL;
    int r;

    assert(link);
    assert(name);
    assert(hookopts);

    if (name[0] == '\0')
        return bf_err_r(-EINVAL, "link name can't be empty");

    if (!*hookopts) {
        return bf_err_r(-EINVAL,
                        "hookopts are required when creating a new bf_link");
    }

    _hookopts = *hookopts;
    _link = calloc(1, sizeof(*_link));
    if (!_link)
        return -ENOMEM;

    _link->hook = hook;
    _link->fd = -1;
    _link->fd_extra = -1;
    bf_strncpy(_link->name, BPF_OBJ_NAME_LEN, name);

    switch (bf_hook_to_flavor(hook)) {
    case BF_FLAVOR_XDP:
        r = _bf_link_try_attach_xdp(prog_fd, _hookopts->ifindex, hook);
        if (r < 0)
            return bf_err_r(r, "failed to create XDP BPF link");

        fd = r;
        break;
    case BF_FLAVOR_TC:
        r = bf_bpf_link_create(prog_fd, _hookopts->ifindex, hook, 0, 0, 0);
        if (r < 0)
            return bf_err_r(r, "failed to create TC BPF link");

        fd = r;
        break;
    case BF_FLAVOR_CGROUP_SKB:
    case BF_FLAVOR_CGROUP_SOCK_ADDR:
        cgroup_fd = open(_hookopts->cgpath, O_DIRECTORY | O_RDONLY);
        if (cgroup_fd < 0) {
            return bf_err_r(errno, "failed to open cgroup '%s'",
                            _hookopts->cgpath);
        }

        r = bf_bpf_link_create(prog_fd, cgroup_fd, hook, 0, 0, 0);
        if (r < 0)
            return bf_err_r(r, "failed to create cgroup BPF link");

        fd = r;
        break;
    case BF_FLAVOR_NF:
        r = _bf_link_attach_nf(prog_fd, hook, _hookopts->priority, &fd,
                               &fd_extra);
        if (r)
            return bf_err_r(r, "failed to create Netfilter BPF links");
        break;
    default:
        return -ENOTSUP;
    }

    _link->fd = TAKE_FD(fd);
    _link->fd_extra = TAKE_FD(fd_extra);
    _link->hookopts = TAKE_PTR(*hookopts);

    *link = TAKE_PTR(_link);

    return 0;
}

/**
 * @brief Check that a restored link attaches the program `prog_id`.
 *
 * @param fd File descriptor of the link.
 * @param prog_id ID of the BPF program the link must attach.
 * @return 0 if the link matches, or a negative errno value otherwise.
 */
static int _bf_link_check(int fd, uint32_t prog_id)
{
    struct bpf_link_info info;
    int r;

    r = bf_bpf_obj_get_info(fd, &info, sizeof(info));
    if (r < 0)
        return r;

    return info.prog_id == prog_id ? 0 : -EINVAL;
}

/**
 * @brief Update restored hook options from the kernel.
 *
 * The priority of a Netfilter link is the one the kernel reports, not the
 * persisted one: an update that can't attach the chain with its priority
 * keeps a temporary priority.
 *
 * @param fd File descriptor of the restored link.
 * @param hook Hook the link is attached to.
 * @param hookopts Persisted hook options of the link. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
static int _bf_link_refresh_hookopts(int fd, enum bf_hook hook,
                                     struct bf_hookopts *hookopts)
{
    struct bpf_link_info info;
    int r;

    assert(hookopts);

    if (bf_hook_to_flavor(hook) != BF_FLAVOR_NF)
        return 0;

    r = bf_bpf_obj_get_info(fd, &info, sizeof(info));
    if (r < 0)
        return r;

    hookopts->priority = info.netfilter.priority;
    hookopts->used_opts |= BF_FLAG(BF_HOOKOPTS_PRIORITY);

    return 0;
}

int bf_link_new_from_pin(struct bf_link **link, int dir_fd, enum bf_hook hook,
                         uint32_t prog_id, struct bf_hookopts **hookopts)
{
    _free_bf_link_ struct bf_link *_link = NULL;
    int r;

    assert(link);
    assert(hookopts);

    _link = calloc(1, sizeof(*_link));
    if (!_link)
        return -ENOMEM;

    _link->fd = -1;
    _link->fd_extra = -1;
    _link->hook = hook;
    bf_strncpy(_link->name, BPF_OBJ_NAME_LEN, BF_LINK_PIN_NAME);

    r = bf_bpf_obj_get(BF_LINK_PIN_NAME, dir_fd, &_link->fd);
    if (r)
        return r;

    r = _bf_link_check(_link->fd, prog_id);
    if (r)
        return bf_err_r(r, "pinned BPF link 'bf_link' doesn't match the chain");

    if (!*hookopts) {
        return bf_err_r(-EINVAL,
                        "pinned BPF link 'bf_link' has no hook options");
    }

    r = _bf_link_refresh_hookopts(_link->fd, hook, *hookopts);
    if (r)
        return bf_err_r(r, "failed to read the hook options of 'bf_link'");

    r = bf_bpf_obj_get(BF_LINK_EXTRA_PIN_NAME, dir_fd, &_link->fd_extra);
    if (r && r != -ENOENT) {
        return bf_err_r(r,
                        "failed to open pinned extra BPF link 'bf_link_extra'");
    }

    if (_link->fd_extra >= 0) {
        r = _bf_link_check(_link->fd_extra, prog_id);
        if (r) {
            return bf_err_r(
                r, "pinned BPF link 'bf_link_extra' doesn't match the chain");
        }
    }

    _link->hookopts = TAKE_PTR(*hookopts);
    *link = TAKE_PTR(_link);

    return 0;
}

void bf_link_free(struct bf_link **link)
{
    assert(link);

    if (!*link)
        return;

    bf_hookopts_free(&(*link)->hookopts);
    closep(&(*link)->fd);
    closep(&(*link)->fd_extra);
    BF_FREEP(link);
}

void bf_link_dump(const struct bf_link *link, prefix_t *prefix)
{
    assert(link);
    assert(prefix);

    DUMP(prefix, "struct bf_link at %p", link);

    bf_dump_prefix_push(prefix);
    DUMP(prefix, "name: %s", link->name);
    DUMP(prefix, "hook: %s", bf_hook_to_str(link->hook));

    DUMP(prefix, "hookopts: struct bf_hookopts *");
    bf_dump_prefix_push(prefix);
    bf_hookopts_dump(link->hookopts, prefix);
    bf_dump_prefix_pop(prefix);

    DUMP(prefix, "fd: %d", link->fd);
    DUMP(bf_dump_prefix_last(prefix), "fd_extra: %d", link->fd_extra);
    bf_dump_prefix_pop(prefix);
}

/**
 * @brief Try to attach an XDP program, probing for the best available mode.
 *
 * Tries driver mode first, falling back to SKB mode.
 *
 * @param prog_fd File descriptor of the BPF program to attach.
 * @param ifindex Network interface index to attach the program to.
 * @param hook Hook to attach the program to.
 * @return File descriptor of the created link on success, negative errno on failure.
 */
static int _bf_link_try_attach_xdp(int prog_fd, int ifindex, enum bf_hook hook)
{
    int r;

    r = bf_bpf_link_create(prog_fd, ifindex, hook, XDP_FLAGS_DRV_MODE, 0, 0);
    if (r >= 0)
        return r;

    r = bf_bpf_link_create(prog_fd, ifindex, hook, XDP_FLAGS_SKB_MODE, 0, 0);
    if (r >= 0) {
        bf_warn(
            "XDP driver mode unavailable, attached in generic XDP (SKB) mode");
    }

    return r;
}

/**
 * @brief Replace the program of a Netfilter chain.
 *
 * Netfilter links can't be updated, and the kernel refuses two BPF programs
 * with the same priority on a hook. The new program is attached with a free
 * temporary priority before the links of the current program are detached,
 * so the hook is always filtered. The new program is then attached with the
 * chain's priority, and the temporary links are closed.
 *
 * If the new program can't be attached with the chain's priority, the chain
 * keeps the temporary links and their priority.
 *
 * @param link Link to update. Can't be NULL.
 * @param prog_fd File descriptor of the new BPF program.
 * @return 0 on success, or a negative errno value on failure. On failure, the
 *         link is unchanged.
 */
static int _bf_link_update_nf(struct bf_link *link, int prog_fd)
{
    _cleanup_close_ int tmp_inet_fd = -1;
    _cleanup_close_ int tmp_inet6_fd = -1;
    _cleanup_close_ int new_inet_fd = -1;
    _cleanup_close_ int new_inet6_fd = -1;
    int priority;
    int tmp_priority;
    int r = -EBUSY;

    assert(link);

    priority = link->hookopts->priority;

    for (int i = 1; i <= _BF_LINK_NF_TMP_PRIORITIES && r == -EBUSY; ++i) {
        if (priority > INT_MAX - i)
            break;

        tmp_priority = priority + i;
        r = _bf_link_attach_nf(prog_fd, link->hook, tmp_priority, &tmp_inet_fd,
                               &tmp_inet6_fd);
    }
    if (r) {
        return bf_err_r(r,
                        "failed to attach the program to a temporary priority");
    }

    /* The links are pinned, so closing them only drops a reference: they
     * would stay attached, and their priority would stay busy. */
    (void)bf_bpf_link_detach(link->fd);
    closep(&link->fd);
    if (link->fd_extra >= 0)
        (void)bf_bpf_link_detach(link->fd_extra);
    closep(&link->fd_extra);

    r = _bf_link_attach_nf(prog_fd, link->hook, priority, &new_inet_fd,
                           &new_inet6_fd);
    if (r) {
        bf_warn_r(r, "failed to attach the program to priority %d, using %d",
                  priority, tmp_priority);
        link->fd = TAKE_FD(tmp_inet_fd);
        link->fd_extra = TAKE_FD(tmp_inet6_fd);
        link->hookopts->priority = tmp_priority;

        return 0;
    }

    link->fd = TAKE_FD(new_inet_fd);
    link->fd_extra = TAKE_FD(new_inet6_fd);

    return 0;
}

int bf_link_update(struct bf_link *link, int prog_fd)
{
    int r;

    assert(link);

    switch (bf_hook_to_flavor(link->hook)) {
    case BF_FLAVOR_XDP:
    case BF_FLAVOR_TC:
    case BF_FLAVOR_CGROUP_SKB:
    case BF_FLAVOR_CGROUP_SOCK_ADDR:
        r = bf_bpf_link_update(link->fd, prog_fd);
        break;
    case BF_FLAVOR_NF:
        r = _bf_link_update_nf(link, prog_fd);
        break;
    default:
        return -ENOTSUP;
    }

    return r;
}

int bf_link_pin(struct bf_link *link, struct bf_lock *lock, bool replace)
{
    const char *name = replace ? _BF_LINK_TMP_PIN_NAME : BF_LINK_PIN_NAME;
    const char *name_extra =
        replace ? _BF_LINK_EXTRA_TMP_PIN_NAME : BF_LINK_EXTRA_PIN_NAME;
    int dir_fd;
    int r;

    assert(link);
    assert(lock);

    dir_fd = lock->chain_fd;

    if (replace) {
        // Remove stale temporary pins if present.
        unlinkat(dir_fd, name, 0);
        unlinkat(dir_fd, name_extra, 0);
    }

    r = bf_bpf_obj_pin(name, link->fd, dir_fd);
    if (r)
        return bf_err_r(r, "failed to pin BPF link");

    if (link->fd_extra >= 0) {
        r = bf_bpf_obj_pin(name_extra, link->fd_extra, dir_fd);
        if (r) {
            unlinkat(dir_fd, name, 0);
            return bf_err_r(r, "failed to pin extra BPF link");
        }
    }

    if (!replace)
        return 0;

    // The chain is restored from bf_link: replacing it publishes the links.
    r = renameat(dir_fd, name, dir_fd, BF_LINK_PIN_NAME);
    if (r) {
        r = -errno;
        unlinkat(dir_fd, name, 0);
        unlinkat(dir_fd, name_extra, 0);
        return bf_err_r(r, "failed to replace the pinned BPF link");
    }

    if (link->fd_extra >= 0) {
        r = renameat(dir_fd, name_extra, dir_fd, BF_LINK_EXTRA_PIN_NAME);
        if (r) {
            return bf_err_r(
                -errno,
                "failed to replace the pinned extra BPF link, rename '%s' to '%s' in the chain's directory",
                name_extra, BF_LINK_EXTRA_PIN_NAME);
        }
    }

    return 0;
}

void bf_link_unpin(struct bf_link *link, struct bf_lock *lock)
{
    assert(lock);

    (void)link;

    // The chain is restored from bf_link: remove it last.
    if (unlinkat(lock->chain_fd, BF_LINK_EXTRA_PIN_NAME, 0) < 0 &&
        errno != ENOENT)
        bf_warn_r(errno, "failed to unlink the extra BPF link");

    if (unlinkat(lock->chain_fd, BF_LINK_PIN_NAME, 0) < 0 && errno != ENOENT)
        bf_warn_r(errno, "failed to unlink the BPF link");
}
