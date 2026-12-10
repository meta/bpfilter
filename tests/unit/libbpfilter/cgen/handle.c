/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include "cgen/handle.h"

#include <errno.h>
#include <fcntl.h>

#include <bpfilter/helper.h>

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

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(new_from_pin_failure),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
