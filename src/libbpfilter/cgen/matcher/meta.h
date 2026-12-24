/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 */

#pragma once

#include <stdbool.h>

#include <bpfilter/hook.h>

struct bf_matcher;
struct bf_codegen;

/**
 * @brief Check if a hook provides the input interface of a packet.
 *
 * The hooks providing an input interface are the hooks supporting
 * `BF_MATCHER_META_IIF`: their prologue must store the interface index in
 * `bf_runtime.iifindex`.
 *
 * @param hook Hook to check.
 * @return True if `hook` supports `BF_MATCHER_META_IIF`, false otherwise.
 */
bool bf_matcher_meta_hook_has_iif(enum bf_hook hook);

/**
 * @brief Check if a hook provides the output interface of a packet.
 *
 * The hooks providing an output interface are the hooks supporting
 * `BF_MATCHER_META_OIF`: their prologue must store the interface index in
 * `bf_runtime.oifindex`.
 *
 * @param hook Hook to check.
 * @return True if `hook` supports `BF_MATCHER_META_OIF`, false otherwise.
 */
bool bf_matcher_meta_hook_has_oif(enum bf_hook hook);

int bf_matcher_generate_meta(struct bf_codegen *program,
                             const struct bf_matcher *matcher);
