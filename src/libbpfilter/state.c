/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include "state.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpfilter/bpf.h>
#include <bpfilter/chain.h>
#include <bpfilter/ctx.h>
#include <bpfilter/helper.h>
#include <bpfilter/hook.h>
#include <bpfilter/logger.h>

#include "cgen/handle.h"
#include "cgen/prog/map.h"
#include "core/lock.h"

static void _bf_state_free_dir(DIR **dir)
{
    if (*dir)
        closedir(*dir);
}

#define _free_dir_ __attribute__((cleanup(_bf_state_free_dir)))

/**
 * Size of the value of the `bf_hookopts` map.
 *
 * The kernel can't resize a map, nor unbind it from a program. The size is
 * fixed so `bf_chain_attach()` can write other hook options to the map a
 * failed attach left on the program. It fits a cgroup path of `PATH_MAX`
 * bytes and the other hook options.
 */
#define _BF_HOOKOPTS_MAP_VALUE_SIZE (PATH_MAX + 128)

/**
 * @brief Store serialized data in a map bound to a program.
 *
 * The map is a single-entry array. The program holds it once it's bound:
 * the map lives as long as the program, and is found from it.
 *
 * @param handle Handle with a loaded program. Can't be NULL.
 * @param name Name of the map. Can't be NULL.
 * @param type Type of the map.
 * @param pack Serialized data to store. Can't be NULL.
 * @param value_size Size of the map's value: the data is padded with zeroes.
 *        If 0, the map is sized for the data.
 * @param map Map to write. If `*map` is NULL, a new map is created, bound
 *        to the program, and returned: the caller owns it. Otherwise, the
 *        data is written to `*map`, which must use `value_size`. Unchanged
 *        on failure. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
static int _bf_state_bind_pack(const struct bf_handle *handle, const char *name,
                               enum bf_map_type type, bf_wpack_t *pack,
                               size_t value_size, struct bf_map **map)
{
    _free_bf_map_ struct bf_map *_map = NULL;
    _cleanup_free_ void *padded = NULL;
    const void *data;
    size_t data_len;
    uint32_t key = 0;
    int r;

    assert(handle);
    assert(name);
    assert(pack);
    assert(map);

    r = bf_wpack_get_data(pack, &data, &data_len);
    if (r)
        return bf_err_r(r, "failed to get serialized data for map '%s'", name);

    if (!value_size)
        value_size = data_len;
    if (data_len > value_size)
        return bf_err_r(-E2BIG, "serialized data is too big for map '%s'",
                        name);

    if (data_len < value_size) {
        padded = calloc(1, value_size);
        if (!padded)
            return -ENOMEM;

        memcpy(padded, data, data_len);
        data = padded;
    }

    if (*map) {
        if ((*map)->value_size != value_size)
            return bf_err_r(-EINVAL, "map '%s' has an unexpected size", name);

        r = bf_map_set_elem(*map, &key, data);
        if (r)
            return bf_err_r(r, "failed to write map '%s'", name);

        return 0;
    }

    r = bf_map_new(&_map, name, type, sizeof(key), value_size, 1);
    if (r)
        return bf_err_r(r, "failed to create map '%s'", name);

    r = bf_map_set_elem(_map, &key, data);
    if (r)
        return bf_err_r(r, "failed to write map '%s'", name);

    r = bf_bpf_prog_bind_map(handle->prog_fd, _map->fd);
    if (r)
        return bf_err_r(r, "failed to bind map '%s' to the program", name);

    *map = TAKE_PTR(_map);

    return 0;
}

/**
 * @brief Read the serialized data stored by `_bf_state_bind_pack()`.
 *
 * @param map Map to read. Can't be NULL.
 * @param data On success, the content of the map, owned by the caller. Its
 *        size is `map->value_size`. Unchanged on failure. Can't be NULL.
 * @return 0 on success, or a negative errno value on failure.
 */
static int _bf_state_read_map(const struct bf_map *map, void **data)
{
    _cleanup_free_ void *_data = NULL;
    uint32_t key = 0;
    int r;

    assert(map);
    assert(data);

    // The value is read with a 4-byte key into a buffer of `value_size` bytes.
    if (map->bpf_type != BF_BPF_MAP_TYPE_ARRAY || map->n_elems != 1 ||
        map->key_size != sizeof(key) || map->value_size == 0)
        return bf_err_r(-EINVAL, "map '%s' is not a valid state map",
                        map->name);

    _data = malloc(map->value_size);
    if (!_data)
        return -ENOMEM;

    r = bf_bpf_map_lookup_elem(map->fd, &key, _data);
    if (r)
        return bf_err_r(r, "failed to read map '%s'", map->name);

    *data = TAKE_PTR(_data);

    return 0;
}

int bf_state_persist_hookopts(struct bf_handle *handle,
                              const struct bf_hookopts *hookopts)
{
    _free_bf_wpack_ bf_wpack_t *pack = NULL;
    int r;

    assert(handle);
    assert(hookopts);

    r = bf_wpack_new(&pack);
    if (r)
        return bf_err_r(r, "failed to create wpack for hook options");

    r = bf_hookopts_pack(hookopts, pack);
    if (r)
        return bf_err_r(r, "failed to pack hook options");

    return _bf_state_bind_pack(handle, BF_HOOKOPTS_MAP_NAME,
                               BF_MAP_TYPE_HOOKOPTS, pack,
                               _BF_HOOKOPTS_MAP_VALUE_SIZE, &handle->hookopts);
}

int bf_state_persist(const struct bf_chain *chain, struct bf_handle *handle,
                     const struct bf_hookopts *hookopts)
{
    _free_bf_wpack_ bf_wpack_t *pack = NULL;
    int r;

    assert(chain);
    assert(handle);

    if (handle->ctx)
        return bf_err_r(-EEXIST, "the chain is already persisted");

    r = bf_wpack_new(&pack);
    if (r)
        return bf_err_r(r, "failed to create wpack for chain state");

    r = bf_chain_pack(chain, pack);
    if (r)
        return bf_err_r(r, "failed to pack chain state");

    r = _bf_state_bind_pack(handle, BF_CTX_MAP_NAME, BF_MAP_TYPE_CTX, pack, 0,
                            &handle->ctx);
    if (r)
        return r;

    return hookopts ? bf_state_persist_hookopts(handle, hookopts) : 0;
}

int bf_state_restore(struct bf_lock *lock, struct bf_chain **chain,
                     struct bf_handle **handle)
{
    _free_bf_rpack_ bf_rpack_t *pack = NULL;
    _free_bf_rpack_ bf_rpack_t *hookopts_pack = NULL;
    _free_bf_chain_ struct bf_chain *_chain = NULL;
    _free_bf_handle_ struct bf_handle *_handle = NULL;
    _free_bf_hookopts_ struct bf_hookopts *hookopts = NULL;
    _cleanup_free_ void *data = NULL;
    _cleanup_free_ void *hookopts_data = NULL;
    int r;

    assert(chain);
    assert(handle);
    assert(lock);

    if (!bf_ctx_is_setup())
        return bf_err_r(-EINVAL, "context is not initialized");

    /* Before the chain was restored from its link or program, the context
     * map was pinned in the chain directory. Such a chain can't be restored:
     * its maps are not bound to its program. */
    if (faccessat(lock->chain_fd, BF_CTX_MAP_NAME, F_OK, AT_SYMLINK_NOFOLLOW) ==
        0) {
        return bf_err_r(
            -ENOTSUP,
            "chain '%s' was created by an older version of bpfilter: remove %s/bpfilter/%s, then create the chain again",
            lock->chain_name, bf_ctx_get_bpffs_path(), lock->chain_name);
    }

    r = bf_handle_new_from_pin(&_handle, lock);
    if (r) {
        return bf_err_r(r, "failed to restore the BPF objects of chain '%s'",
                        lock->chain_name);
    }

    if (!_handle->ctx) {
        return bf_err_r(-EINVAL, "chain '%s' has no serialized context",
                        lock->chain_name);
    }

    r = _bf_state_read_map(_handle->ctx, &data);
    if (r) {
        return bf_err_r(r, "failed to read context of chain '%s'",
                        lock->chain_name);
    }

    r = bf_rpack_new(&pack, data, _handle->ctx->value_size);
    if (r) {
        return bf_err_r(r, "failed to create rpack for state of chain '%s'",
                        lock->chain_name);
    }

    r = bf_chain_new_from_pack(&_chain, bf_rpack_root(pack));
    if (r) {
        return bf_err_r(r, "failed to deserialize state of chain '%s'",
                        lock->chain_name);
    }

    if (!bf_streq(_chain->name, lock->chain_name)) {
        return bf_err_r(-EINVAL,
                        "serialized chain '%s' doesn't match directory '%s'",
                        _chain->name, lock->chain_name);
    }

    // Only an attached chain has hook options
    if (_handle->hookopts) {
        r = _bf_state_read_map(_handle->hookopts, &hookopts_data);
        if (r) {
            return bf_err_r(r, "failed to read hook options of chain '%s'",
                            lock->chain_name);
        }

        r = bf_rpack_new(&hookopts_pack, hookopts_data,
                         _handle->hookopts->value_size);
        if (r) {
            return bf_err_r(
                r, "failed to create rpack for hook options of chain '%s'",
                lock->chain_name);
        }

        r = bf_hookopts_new_from_pack(&hookopts, bf_rpack_root(hookopts_pack));
        if (r) {
            return bf_err_r(r,
                            "failed to deserialize hook options of chain '%s'",
                            lock->chain_name);
        }
    }

    r = bf_handle_restore_link(_handle, lock, _chain->hook, &hookopts);
    if (r) {
        return bf_err_r(r, "failed to restore the link of chain '%s'",
                        lock->chain_name);
    }

    *chain = TAKE_PTR(_chain);
    *handle = TAKE_PTR(_handle);

    return 0;
}

int bf_state_discover(struct bf_lock *lock, bool fail_on_error,
                      bf_list **chains, bf_list **handles)
{
    _free_bf_list_ bf_list *_chains = NULL;
    _free_bf_list_ bf_list *_handles = NULL;
    _free_dir_ DIR *dir = NULL;
    struct dirent *entry;
    int iter_fd;
    int r;

    assert(lock);
    assert(chains);
    assert(handles);

    if (!bf_ctx_is_setup())
        return bf_err_r(-EINVAL, "context is not initialized");

    r = bf_list_new(&_chains,
                    &bf_list_ops_default(bf_chain_free, bf_chain_pack));
    if (r)
        return bf_err_r(r, "failed to allocate chain list");

    r = bf_list_new(&_handles, &bf_list_ops_default(bf_handle_free, NULL));
    if (r)
        return bf_err_r(r, "failed to allocate handle list");

    /* fdopendir() takes ownership of the fd. Open the directory again so
     * iteration doesn't advance lock->pindir_fd: ruleset replacement can
     * discover chains again when it cleans up a partial load. */
    iter_fd = openat(lock->pindir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (iter_fd < 0)
        return bf_err_r(-errno, "failed to open pin directory for iteration");

    dir = fdopendir(iter_fd);
    if (!dir) {
        r = -errno;
        close(iter_fd);
        return bf_err_r(r, "failed to open pin directory for iteration");
    }

    while (true) {
        _free_bf_chain_ struct bf_chain *chain = NULL;
        _free_bf_handle_ struct bf_handle *handle = NULL;

        errno = 0;
        entry = readdir(dir);
        if (!entry && errno != 0) {
            if (fail_on_error)
                return bf_err_r(-errno, "failed to read pin directory");
            bf_warn_r(errno, "readdir failed, returning partial results");
            break;
        }
        if (!entry)
            break;

        if (bf_streq(entry->d_name, ".") || bf_streq(entry->d_name, ".."))
            continue;

        if (entry->d_type != DT_DIR)
            continue;

        /* Skip in-flight staging directories owned by concurrent writers. */
        if (bf_strneq(entry->d_name, BF_LOCK_STAGING_PREFIX,
                      sizeof(BF_LOCK_STAGING_PREFIX) - 1))
            continue;

        r = bf_lock_acquire_chain(lock, entry->d_name, BF_LOCK_READ, false);
        if (r) {
            if (fail_on_error) {
                return bf_err_r(r, "failed to acquire READ lock on chain '%s'",
                                entry->d_name);
            }
            bf_warn_r(r, "failed to acquire READ lock on chain '%s', skipping",
                      entry->d_name);
            continue;
        }

        r = bf_state_restore(lock, &chain, &handle);
        if (r) {
            bf_lock_release_chain(lock);
            if (fail_on_error)
                return bf_err_r(r, "failed to restore chain '%s'",
                                entry->d_name);
            bf_warn_r(r, "failed to restore chain '%s', skipping",
                      entry->d_name);
            continue;
        }

        bf_lock_release_chain(lock);

        r = bf_list_push(_chains, (void **)&chain);
        if (r) {
            if (fail_on_error)
                return bf_err_r(r, "failed to add chain '%s' to discovery",
                                entry->d_name);
            bf_warn_r(r, "failed to push chain '%s' to list, skipping",
                      entry->d_name);
            continue;
        }

        r = bf_list_push(_handles, (void **)&handle);
        if (r) {
            bf_list_delete(_chains, bf_list_get_tail(_chains));
            if (fail_on_error)
                return bf_err_r(r, "failed to add handle '%s' to discovery",
                                entry->d_name);
            bf_warn_r(r, "failed to push handle '%s' to list, skipping",
                      entry->d_name);
        }
    }

    *chains = TAKE_PTR(_chains);
    *handles = TAKE_PTR(_handles);

    return 0;
}
