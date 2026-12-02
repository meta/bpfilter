/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include "cgen/prog/map.h"

#include <fcntl.h>

#include <bpfilter/helper.h>
#include <bpfilter/pack.h>

#include "mock.h"
#include "test.h"

/* Pack a map named `name`, then restore it while its pin opens as `fd`. */
static int _restore(enum bf_map_type type, const char *name, int fd)
{
    _free_bf_map_ struct bf_map *restored = NULL;
    _free_bf_wpack_ bf_wpack_t *wpack = NULL;
    _free_bf_rpack_ bf_rpack_t *rpack = NULL;
    _cleanup_close_ int dir_fd = -1;
    struct bf_map map = {.type = type, .n_elems = 1, .fd = -1};
    const void *data;
    size_t data_len;

    bf_strncpy(map.name, BPF_OBJ_NAME_LEN, name);
    assert_ok(bf_wpack_new(&wpack));
    assert_ok(bf_map_pack(&map, wpack));
    assert_ok(bf_wpack_get_data(wpack, &data, &data_len));
    assert_ok(bf_rpack_new(&rpack, data, data_len));

    assert_fd(dir_fd = open("/", O_DIRECTORY | O_RDONLY));

    _clean_bft_mock_ bft_mock mock = bft_mock_get(syscall);
    bft_mock_syscall_set_retval(fd);

    return bf_map_new_from_pack(&restored, dir_fd, bf_rpack_root(rpack));
}

static void new_from_pack_invalid_name(void **state)
{
    const struct
    {
        enum bf_map_type type;
        const char *name;
    } cases[] = {
        {BF_MAP_TYPE_COUNTERS, "../bf_cmap"},
        {BF_MAP_TYPE_SET, "bf_set_0000/x"},
        {BF_MAP_TYPE_SET, "bf_set_../x"},
        {BF_MAP_TYPE_SET, "../set_0000"},
    };

    (void)state;

    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        _cleanup_close_ int fd = -1;

        assert_fd(fd = open("/dev/null", O_RDONLY));
        assert_err(_restore(cases[i].type, cases[i].name, fd));
    }
}

static void new_from_pack_set_name(void **state)
{
    // The restored map owns the fd
    int fd = open("/dev/null", O_RDONLY);

    (void)state;

    assert_fd(fd);
    assert_ok(_restore(BF_MAP_TYPE_SET, "bf_set_00ff", fd));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(new_from_pack_invalid_name),
        cmocka_unit_test(new_from_pack_set_name),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
