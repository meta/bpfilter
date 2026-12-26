/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include "bpfilter/if.h"

#include <limits.h>
#include <stdint.h>

#include "fake.h"
#include "test.h"

static void name_and_index(void **state)
{
    const char *name;
    int ifindex;

    (void)state;

    assert_err(bf_if_index_from_name("invalid iface name"));
    assert_int_gte(ifindex = bf_if_index_from_name("lo"), 0);

    assert_null(bf_if_name_from_index(INT_MAX));
    assert_non_null(name = bf_if_name_from_index(ifindex));
    assert_string_equal(name, "lo");
}

static void index_from_str(void **state)
{
    uint32_t ifindex;

    (void)state;

    assert_ok(bf_if_index_from_str("lo", &ifindex));
    assert_int_equal(ifindex, 1);
    assert_ok(bf_if_index_from_str("1", &ifindex));
    assert_int_equal(ifindex, 1);
    assert_ok(bf_if_index_from_str("4294967295", &ifindex));
    assert_int_equal(ifindex, UINT32_MAX);

    assert_err(bf_if_index_from_str("bf_no_such_if", &ifindex));
    assert_err(bf_if_index_from_str("", &ifindex));
    assert_err(bf_if_index_from_str("0", &ifindex));
    assert_err(bf_if_index_from_str("4294967296", &ifindex));
    assert_err(bf_if_index_from_str("1a", &ifindex));

    // strtoul() would accept these, and wrap the negative ones
    assert_err(bf_if_index_from_str("-18446744073709551615", &ifindex));
    assert_err(bf_if_index_from_str("-1", &ifindex));
    assert_err(bf_if_index_from_str(" 1", &ifindex));
    assert_err(bf_if_index_from_str("+1", &ifindex));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(name_and_index),
        cmocka_unit_test(index_from_str),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
