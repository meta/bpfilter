/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include "cgen/prog/map.h"

#include <errno.h>
#include <fcntl.h>

#include <bpfilter/helper.h>

#include "mock.h"
#include "test.h"

static void new_from_id_failure(void **state)
{
    _free_bf_map_ struct bf_map *map = NULL;
    _clean_bft_mock_ bft_mock mock = bft_mock_get(syscall);

    (void)state;
    (void)mock;

    bft_mock_syscall_set_retval(-ENOENT);
    assert_err(bf_map_new_from_id(&map, 1));
    assert_null(map);
}

static void new_from_id_invalid_name(void **state)
{
    _free_bf_map_ struct bf_map *map = NULL;
    // bf_map_new_from_id() owns the fd, and closes it on failure
    int fd = open("/dev/null", O_RDONLY);
    _clean_bft_mock_ bft_mock mock = bft_mock_get(syscall);

    (void)state;
    (void)mock;

    assert_fd(fd);

    /* The mock opens the map, but doesn't fill its info: the empty name is
     * not the name of a bpfilter map. */
    bft_mock_syscall_set_retval(fd);
    assert_err(bf_map_new_from_id(&map, 1));
    assert_null(map);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(new_from_id_failure),
        cmocka_unit_test(new_from_id_invalid_name),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
