/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include "cgen/handle.h"

#include <fcntl.h>

#include <bpfilter/helper.h>
#include <bpfilter/pack.h>

#include "core/lock.h"
#include "mock.h"
#include "test.h"

/* Pack a handle named `prog_name`, then restore it while the program pin
 * opens as `fd`. */
static int _restore(const char *prog_name, int fd)
{
    _free_bf_handle_ struct bf_handle *handle = NULL;
    _free_bf_handle_ struct bf_handle *restored = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    _cleanup_close_ int dir_fd = -1;
    struct bf_lock lock = bf_lock_default();
    const void *data;
    size_t data_len;

    assert_ok(bf_handle_new(&handle, prog_name));
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_handle_pack(handle, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));
    assert_ok(bf_rpack_new(&rpack, data, data_len));

    assert_fd(dir_fd = open("/", O_DIRECTORY | O_RDONLY));
    lock.chain_fd = dir_fd;

    _clean_bft_mock_ bft_mock mock = bft_mock_get(syscall);
    bft_mock_syscall_set_retval(fd);

    return bf_handle_new_from_pack(&restored, &lock, bf_rpack_root(rpack));
}

static void new_from_pack_invalid_prog_name(void **state)
{
    _cleanup_close_ int fd = -1;

    (void)state;

    assert_fd(fd = open("/dev/null", O_RDONLY));
    assert_err(_restore("../bf_prog", fd));
}

static void new_from_pack_prog_name(void **state)
{
    // The restored handle owns the fd
    int fd = open("/dev/null", O_RDONLY);

    (void)state;

    assert_fd(fd);
    assert_ok(_restore(BF_PROG_NAME, fd));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(new_from_pack_invalid_prog_name),
        cmocka_unit_test(new_from_pack_prog_name),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
