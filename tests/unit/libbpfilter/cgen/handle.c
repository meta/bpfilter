/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include "cgen/handle.h"

#include <errno.h>
#include <fcntl.h>

#include <bpfilter/helper.h>

#include "cgen/prog/map.h"
#include "core/lock.h"
#include "mock.h"
#include "test.h"

static void new_from_pin_failure(void **state)
{
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _cleanup_close_ int dir_fd = -1;
    struct bf_lock lock = bf_lock_default();
    _clean_bft_mock_ bft_mock mock = bft_mock_get(syscall);

    (void)state;
    (void)mock;

    assert_fd(dir_fd = open("/", O_DIRECTORY | O_RDONLY));
    lock.chain_fd = dir_fd;

    // Neither the pinned link nor the pinned program can be opened
    bft_mock_syscall_set_retval(-EPERM);
    assert_err(bf_handle_new_from_pin(&handle, &lock));
    assert_null(handle);
}

static void unload_closes_persistence_maps(void **state)
{
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _cleanup_close_ int source_fd = -1;
    struct bf_map source = {};
    int ctx_fd;
    int hookopts_fd;

    (void)state;

    assert_fd(source_fd = open("/", O_DIRECTORY | O_RDONLY));
    source.fd = source_fd;

    assert_ok(bf_handle_new(&handle, BF_PROG_NAME));
    assert_ok(bf_map_dup(&handle->ctx, &source));
    assert_ok(bf_map_dup(&handle->hookopts, &source));
    ctx_fd = handle->ctx->fd;
    hookopts_fd = handle->hookopts->fd;

    bf_handle_unload(handle);
    assert_null(handle->ctx);
    assert_null(handle->hookopts);
    assert_int_equal(fcntl(ctx_fd, F_GETFD), -1);
    assert_int_equal(errno, EBADF);
    assert_int_equal(fcntl(hookopts_fd, F_GETFD), -1);
    assert_int_equal(errno, EBADF);

    // Unloading an already unloaded handle is safe.
    bf_handle_unload(handle);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(new_from_pin_failure),
        cmocka_unit_test(unload_closes_persistence_maps),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
