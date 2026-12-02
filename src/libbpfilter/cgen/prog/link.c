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

static int _bf_link_try_attach_xdp(int prog_fd, int ifindex, enum bf_hook hook);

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
        r = bf_bpf_link_create(prog_fd, 0, hook, 0, PF_INET,
                               _hookopts->priorities[0]);
        if (r < 0)
            return bf_err_r(r, "failed to create nf_inet BPF link");

        fd = r;

        r = bf_bpf_link_create(prog_fd, 0, hook, 0, PF_INET6,
                               _hookopts->priorities[0]);
        if (r < 0)
            return bf_err_r(r, "failed to create nf_inet6 BPF link");

        fd_extra = r;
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

int bf_link_new_from_pack(struct bf_link **link, int dir_fd, uint32_t prog_id,
                          bf_rpack_node_t node)
{
    _free_bf_link_ struct bf_link *_link = NULL;
    _cleanup_free_ char *name = NULL;
    bf_rpack_node_t child;
    int r;

    assert(link);

    r = bf_rpack_kv_str(node, "name", &name);
    if (r)
        return bf_rpack_key_err(r, "bf_link.name");

    _link = calloc(1, sizeof(*_link));
    if (!_link)
        return -ENOMEM;

    _link->fd = -1;
    _link->fd_extra = -1;
    bf_strncpy(_link->name, BPF_OBJ_NAME_LEN, name);

    r = bf_rpack_kv_enum(node, "hook", &_link->hook, 0, _BF_HOOK_MAX);
    if (r)
        return bf_rpack_key_err(r, "bf_link.hook");

    r = bf_rpack_kv_node(node, "hookopts", &child);
    if (r)
        return bf_rpack_key_err(r, "bf_link.hookopts");
    r = bf_hookopts_new_from_pack(&_link->hookopts, child);
    if (r)
        return r;

    r = bf_bpf_obj_get("bf_link", dir_fd, &_link->fd);
    if (r)
        return bf_err_r(r, "failed to open pinned BPF link 'bf_link'");

    r = _bf_link_check(_link->fd, prog_id);
    if (r)
        return bf_err_r(r, "pinned BPF link 'bf_link' doesn't match the chain");

    r = bf_bpf_obj_get("bf_link_extra", dir_fd, &_link->fd_extra);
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

int bf_link_pack(const struct bf_link *link, bf_wpack_t *pack)
{
    assert(link);
    assert(pack);

    bf_wpack_kv_str(pack, "name", link->name);
    bf_wpack_kv_enum(pack, "hook", link->hook);
    bf_wpack_open_object(pack, "hookopts");
    bf_hookopts_pack(link->hookopts, pack);
    bf_wpack_close_object(pack);

    return bf_wpack_is_valid(pack) ? 0 : -EINVAL;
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

static int _bf_link_update_nf(struct bf_link *link, int prog_fd)
{
    _cleanup_close_ int new_inet_fd = -1;
    _cleanup_close_ int new_inet6_fd = -1;
    struct bf_hookopts opts;
    int r;

    assert(link);

    opts = *link->hookopts;

    // Attach new program to both inet4 and inet6 using the unused priority
    // This ensures the network is never left unfiltered
    r = bf_bpf_link_create(prog_fd, 0, link->hook, 0, PF_INET,
                           opts.priorities[1]);
    if (r < 0)
        return bf_err_r(r, "failed to create nf_inet BPF link");
    new_inet_fd = r;

    r = bf_bpf_link_create(prog_fd, 0, link->hook, 0, PF_INET6,
                           opts.priorities[1]);
    if (r < 0)
        return bf_err_r(r, "failed to create nf_inet6 BPF link");
    new_inet6_fd = r;

    /* Detach old links - safe now that new ones are active. They were
     * unpinned, so closing them only drops a reference: they would stay
     * attached until bpffs releases the pinned inode, the old program would
     * keep filtering, and its priority would stay busy. */
    (void)bf_bpf_link_detach(link->fd);
    closep(&link->fd);
    if (link->fd_extra >= 0)
        (void)bf_bpf_link_detach(link->fd_extra);
    closep(&link->fd_extra);

    // Update link with new file descriptors
    link->fd = TAKE_FD(new_inet_fd);
    link->fd_extra = TAKE_FD(new_inet6_fd);

    // Swap priorities so priorities[0] reflects the currently active priority
    link->hookopts->priorities[0] = opts.priorities[1];
    link->hookopts->priorities[1] = opts.priorities[0];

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

int bf_link_pin(struct bf_link *link, struct bf_lock *lock)
{
    int r;

    assert(link);
    assert(lock);

    r = bf_bpf_obj_pin("bf_link", link->fd, lock->chain_fd);
    if (r)
        return bf_err_r(r, "failed to pin BPF link");

    if (link->fd_extra >= 0) {
        r = bf_bpf_obj_pin("bf_link_extra", link->fd_extra, lock->chain_fd);
        if (r) {
            bf_link_unpin(link, lock);
            return bf_err_r(r, "failed to pin extra BPF link");
        }
    }

    return 0;
}

void bf_link_unpin(struct bf_link *link, struct bf_lock *lock)
{
    int r;

    assert(lock);

    (void)link;

    r = unlinkat(lock->chain_fd, "bf_link", 0);
    if (r < 0 && errno != ENOENT) {
        // Do not warn on ENOENT, we want the file to be gone!
        bf_warn_r(errno,
                  "failed to unlink BPF link, assuming the link is not pinned");
    }

    r = unlinkat(lock->chain_fd, "bf_link_extra", 0);
    if (r < 0 && errno != ENOENT) {
        // Do not warn on ENOENT, we want the file to be gone!
        bf_warn_r(
            errno,
            "failed to unlink extra BPF link, assuming the link is not pinned");
    }
}
