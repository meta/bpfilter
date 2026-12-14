/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include "opts.h"

#include <argp.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <bpfilter/bpfilter.h>
#include <bpfilter/ctx.h>
#include <bpfilter/helper.h>
#include <bpfilter/logger.h>

#include "bpfilter/core/list.h"
#include "chain.h"
#include "ruleset.h"

/**
 * @brief Create a section header in the documentation.
 *
 * By creating an `argp_option` with no name or key, argph will print the option
 * as a section header.
 *
 * @param object Object type to create a section for.
 */
#define BFC_HELP_SECTION(object)                                               \
    {.group = (int)(object) + 1, .doc = _bfc_object_strs[object]}

/**
 * @brief Create a entry in the previous documentation section.
 *
 * @param action Action to create an entry for.
 * @param help Documentation for that entry.
 */
#define BFC_HELP_ENTRY(action, help)                                           \
    {.name = _bfc_action_strs[action], .doc = (help), .flags = OPTION_DOC}

/**
 * @brief Get key value for long-only flag.
 *
 * By passing non-printable character to argp, we can create
 * long-only flag. This macro shifts the IDs into non-printable space.
 *
 * @param id Unique ID number.
 */
#define BFC_OPT_LONG_FLAG_ONLY(id) (1000 + (id))

/// Index of the ACTION argument in argv, set during stage-1 parsing.
static int _bfc_action_argv_idx = 0;

static const char * const _bfc_object_strs[] = {
    "ruleset", // BFC_OBJECT_RULESET
    "chain", // BFC_OBJECT_CHAIN
};
static_assert_enum_mapping(_bfc_object_strs, _BFC_OBJECT_MAX);

static const char *bfc_object_to_str(enum bfc_object object)
{
    return _bfc_object_strs[object];
}

static enum bfc_object _bfc_object_from_str(const char *str)
{
    assert(str);

    for (enum bfc_object object = 0; object < _BFC_OBJECT_MAX; ++object) {
        if (bf_streq(_bfc_object_strs[object], str))
            return object;
    }

    return -EINVAL;
}

static const char * const _bfc_action_strs[] = {
    "set", // BFC_ACTION_SET
    "get", // BFC_ACTION_GET
    "logs", // BFC_ACTION_LOGS
    "load", // BFC_ACTION_LOAD
    "attach", // BFC_ACTION_ATTACH
    "update", // BFC_ACTION_UPDATE
    "update-set", // BFC_ACTION_UPDATE_SET
    "flush", // BFC_ACTION_FLUSH
};
static_assert_enum_mapping(_bfc_action_strs, _BFC_ACTION_MAX);

static const char *bfc_action_to_str(enum bfc_action action)
{
    return _bfc_action_strs[action];
}

static enum bfc_action _bfc_action_from_str(const char *str)
{
    assert(str);

    for (enum bfc_action action = 0; action < _BFC_ACTION_MAX; ++action) {
        if (bf_streq(_bfc_action_strs[action], str))
            return action;
    }

    return -EINVAL;
}

static const char * const _bfc_verbose_strs[] = {
    [BF_VERBOSE_DEBUG] = "debug",
    [BF_VERBOSE_BPF] = "bpf",
    [BF_VERBOSE_BYTECODE] = "bytecode",
};
static_assert_enum_mapping(_bfc_verbose_strs, _BF_VERBOSE_MAX);

static enum bf_verbose _bfc_verbose_from_str(const char *str)
{
    assert(str);

    for (enum bf_verbose op = 0; op < _BF_VERBOSE_MAX; ++op) {
        if (bf_streq(_bfc_verbose_strs[op], str))
            return op;
    }

    return -EINVAL;
}

/**
 * Deprecated global option keys. These are stage-1 only flags and must not
 * be part of `bfc_opts_option_id` (which indexes `_bfc_options[]`).
 */
enum
{
    _BFC_DEPRECATED_NO_IPTABLES = 100,
    _BFC_DEPRECATED_NO_NFTABLES,
    _BFC_DEPRECATED_NO_CLI,
};

enum bfc_opts_option_id
{
    BFC_OPT_HELP,
    BFC_OPT_USAGE,
    BFC_OPT_VERSION,
    BFC_OPT_RULESET_FROM_STR,
    BFC_OPT_RULESET_FROM_FILE,
    BFC_OPT_CHAIN_FROM_STR,
    BFC_OPT_CHAIN_FROM_FILE,
    BFC_OPT_CHAIN_NAME,
    BFC_OPT_CHAIN_HOOK_OPTS,
    BFC_OPT_SET_NAME,
    BFC_OPT_SET_ADD,
    BFC_OPT_SET_REMOVE,
    BFC_OPT_DRY_RUN,
    BFC_OPT_NO_SET_CONTENT,
    _BFC_OPT_MAX,
};

static const struct bfc_opts_cmd _bfc_opts_cmds[] = {
    {
        .name = "bfcli ruleset set",
        .object = BFC_OBJECT_RULESET,
        .action = BFC_ACTION_SET,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_RULESET_FROM_STR,
                               BFC_OPT_RULESET_FROM_FILE, BFC_OPT_DRY_RUN),
        .required_opts =
            BF_FLAGS(BFC_OPT_RULESET_FROM_STR, BFC_OPT_RULESET_FROM_FILE),
        .doc =
            "Set the ruleset.\vRemove all the chains on the system and "
            "replaced them with the one provided in --from-file or --from-str.",
        .cb = bfc_ruleset_set,
    },
    {
        .name = "bfcli ruleset get",
        .object = BFC_OBJECT_RULESET,
        .action = BFC_ACTION_GET,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_NO_SET_CONTENT),
        .doc = "Print the ruleset.\vPrint the current ruleset.",
        .cb = bfc_ruleset_get,
    },
    {
        .name = "bfcli ruleset flush",
        .object = BFC_OBJECT_RULESET,
        .action = BFC_ACTION_FLUSH,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION),
        .doc = "Delete the ruleset.\vRemove every chain from the system.",
        .cb = bfc_ruleset_flush,
    },
    {
        .name = "bfcli chain set",
        .object = BFC_OBJECT_CHAIN,
        .action = BFC_ACTION_SET,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_CHAIN_FROM_STR, BFC_OPT_CHAIN_FROM_FILE,
                               BFC_OPT_CHAIN_NAME, BFC_OPT_DRY_RUN),
        .required_opts =
            BF_FLAGS(BFC_OPT_CHAIN_FROM_STR, BFC_OPT_CHAIN_FROM_FILE),
        .doc =
            "Set a new chain\vCreate a new chain, attach it if hook options "
            "are defined. Any existing chain with the same --name will be "
            "replaced. If --from-str or --from-file contains multiple chains, "
            "--name is used to select the right one.",
        .cb = bfc_chain_set,
    },
    {
        .name = "bfcli chain get",
        .object = BFC_OBJECT_CHAIN,
        .action = BFC_ACTION_GET,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_CHAIN_NAME, BFC_OPT_NO_SET_CONTENT),
        .required_opts = BF_FLAGS(BFC_OPT_CHAIN_NAME),
        .doc =
            "Print an existing chain\vRequest the chain --name and print it.",
        .cb = bfc_chain_get,
    },
    {
        .name = "bfcli chain logs",
        .object = BFC_OBJECT_CHAIN,
        .action = BFC_ACTION_LOGS,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_CHAIN_NAME),
        .required_opts = BF_FLAGS(BFC_OPT_CHAIN_NAME),
        .doc =
            "Print the packets logged by a chain\vIf the chain contains at "
            "least one rule with a log action, print the logs to the console "
            "as they are recorded. Press Ctrl+C to stop.",
        .cb = bfc_chain_logs,
    },
    {
        .name = "bfcli chain load",
        .object = BFC_OBJECT_CHAIN,
        .action = BFC_ACTION_LOAD,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_CHAIN_FROM_STR, BFC_OPT_CHAIN_FROM_FILE,
                               BFC_OPT_CHAIN_NAME, BFC_OPT_DRY_RUN),
        .required_opts =
            BF_FLAGS(BFC_OPT_CHAIN_FROM_STR, BFC_OPT_CHAIN_FROM_FILE),
        .doc =
            "Load a new chain\vCreate a new chain, and load it into the "
            "kernel. An error will be returned if any existing chain has the "
            "same name. If --from-str or --from-file contains multiple chains, "
            "--name is used to select the right one.",
        .cb = bfc_chain_load,
    },
    {
        .name = "bfcli chain attach",
        .object = BFC_OBJECT_CHAIN,
        .action = BFC_ACTION_ATTACH,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_CHAIN_HOOK_OPTS, BFC_OPT_CHAIN_NAME),
        .required_opts = BF_FLAGS(BFC_OPT_CHAIN_NAME),
        .doc =
            "Attach an existing chain\vAttach a loaded chain to a hook. Hook "
            "options defined with --option are specific to the chain and the "
            "hook to attach to.",
        .cb = bfc_chain_attach,
    },
    {
        .name = "bfcli chain update",
        .object = BFC_OBJECT_CHAIN,
        .action = BFC_ACTION_UPDATE,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_CHAIN_FROM_STR, BFC_OPT_CHAIN_FROM_FILE,
                               BFC_OPT_CHAIN_NAME, BFC_OPT_DRY_RUN),
        .required_opts =
            BF_FLAGS(BFC_OPT_CHAIN_FROM_STR, BFC_OPT_CHAIN_FROM_FILE),
        .doc = "Update a chain\vAtomically update chain --name with the new "
               "definition provided by --from-str or --from-file.",
        .cb = bfc_chain_update,
    },
    {
        .name = "bfcli chain update-set",
        .object = BFC_OBJECT_CHAIN,
        .action = BFC_ACTION_UPDATE_SET,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_CHAIN_NAME, BFC_OPT_SET_NAME,
                               BFC_OPT_SET_ADD, BFC_OPT_SET_REMOVE),
        .required_opts = BF_FLAGS(BFC_OPT_CHAIN_NAME, BFC_OPT_SET_NAME),
        .doc = "Update a set in a chain\vAtomically update the content of "
               "one or more named sets in a chain using delta operations. "
               "Each --set-name starts a new set, and the --add and "
               "--remove options that follow it apply to that set. Use "
               "--add to add elements and --remove to remove elements. "
               "Every set needs at least one of --add or --remove, and "
               "all the sets are updated together.",
        .cb = bfc_chain_update_set,
    },
    {
        .name = "bfcli chain flush",
        .object = BFC_OBJECT_CHAIN,
        .action = BFC_ACTION_FLUSH,
        .valid_opts = BF_FLAGS(BFC_OPT_HELP, BFC_OPT_USAGE, BFC_OPT_VERSION,
                               BFC_OPT_CHAIN_NAME),
        .required_opts = BF_FLAGS(BFC_OPT_CHAIN_NAME),
        .doc = "Delete a chain\vRemove a chain from the system.",
        .cb = bfc_chain_flush,
    },
};

static void _bfc_opts_help(struct argp_state *state, const char *arg,
                           struct bfc_opts *opts)
{
    (void)arg;
    (void)opts;

    argp_state_help(state, state->out_stream, ARGP_HELP_STD_HELP);
};

static void _bfc_opts_usage(struct argp_state *state, const char *arg,
                            struct bfc_opts *opts)
{
    (void)arg;
    (void)opts;

    argp_state_help(state, state->out_stream,
                    ARGP_HELP_SHORT_USAGE | ARGP_HELP_EXIT_OK);
};

static void _bfc_opts_version(struct argp_state *state, const char *arg,
                              struct bfc_opts *opts)
{
    (void)arg;
    (void)opts;

    argp_program_version_hook(state->out_stream, state);
    exit(0);
};

static const struct bfc_opts_cmd *_bfc_opts_get_cmd(enum bfc_object object,
                                                    enum bfc_action action)
{
    for (size_t i = 0; i < ARRAY_SIZE(_bfc_opts_cmds); ++i) {
        if (_bfc_opts_cmds[i].object == object &&
            _bfc_opts_cmds[i].action == action)
            return &_bfc_opts_cmds[i];
    }

    return NULL;
}

static error_t _bfc_opts_parser(int key, char *arg, struct argp_state *state)
{
    struct bfc_opts *opts = state->input;

    switch (key) {
    case 'h':
        _bfc_opts_help(state, arg, opts);
        break;
    case BFC_OPT_LONG_FLAG_ONLY(BFC_OPT_USAGE):
        _bfc_opts_usage(state, arg, opts);
        break;
    case 'V':
        _bfc_opts_version(state, arg, opts);
        break;
    case BFC_OPT_LONG_FLAG_ONLY(_BFC_DEPRECATED_NO_IPTABLES):
        bf_warn("option --no-iptables is deprecated");
        break;
    case BFC_OPT_LONG_FLAG_ONLY(_BFC_DEPRECATED_NO_NFTABLES):
        bf_warn("option --no-nftables is deprecated");
        break;
    case BFC_OPT_LONG_FLAG_ONLY(_BFC_DEPRECATED_NO_CLI):
        bf_warn("option --no-cli is deprecated");
        break;
    case 't':
        opts->with_bpf_token = true;
        break;
    case 'b':
        opts->bpffs_path = arg;
        break;
    case 'v': {
        enum bf_verbose opt = _bfc_verbose_from_str(arg);
        if ((int)opt < 0) {
            argp_error(
                state,
                "unknown --verbose option '%s', valid options: [debug, bpf, bytecode]",
                arg);
            break;
        }
        if (opt == BF_VERBOSE_DEBUG)
            bf_log_set_level(BF_LOG_DBG);
        opts->verbose |= BF_FLAG(opt);
        break;
    }
    case ARGP_KEY_ARG:
        if (state->arg_num == 0) {
            opts->object = _bfc_object_from_str(arg);
            if ((int)opts->object < 0)
                argp_error(state, "unknown object '%s'", arg);
        } else if (state->arg_num == 1) {
            opts->action = _bfc_action_from_str(arg);
            if ((int)opts->action < 0)
                argp_error(state, "unknown action '%s'", arg);
            opts->cmd = _bfc_opts_get_cmd(opts->object, opts->action);
            if (!opts->cmd) {
                argp_error(state, "object '%s' does not support action '%s'",
                           bfc_object_to_str(opts->object),
                           bfc_action_to_str(opts->action));
            }
            _bfc_action_argv_idx = state->next - 1;
            state->next = state->argc;
        } else {
            return ARGP_ERR_UNKNOWN;
        }
        break;
    case ARGP_KEY_END:
        if (opts->object == _BFC_OBJECT_MAX || opts->action == _BFC_ACTION_MAX)
            argp_usage(state);
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }

    return 0;
}

static void _bfc_opts_from_str_cb(struct argp_state *state, const char *arg,
                                  struct bfc_opts *opts)
{
    (void)state;

    opts->from_str = arg;
};

static void _bfc_opts_from_file_cb(struct argp_state *state, const char *arg,
                                   struct bfc_opts *opts)
{
    (void)state;

    opts->from_file = arg;
};

static void _bfc_opts_chain_name_cb(struct argp_state *state, const char *arg,
                                    struct bfc_opts *opts)
{
    if (strlen(arg) == 0)
        argp_error(state, "--name can't be empty");

    opts->name = arg;
};

static void _bfc_opts_chain_hook_opts_cb(struct argp_state *state,
                                         const char *arg, struct bfc_opts *opts)
{
    if (bf_hookopts_parse_opt(&opts->hookopts, arg))
        argp_error(state, "failed to parse hook option '%s'", arg);
};

static struct bfc_set_delta *_bfc_current_set_delta(struct bfc_opts *opts)
{
    bf_list_node *tail = bf_list_get_tail(&opts->set_deltas);

    return tail ? bf_list_node_get_data(tail) : NULL;
};

static void _bfc_opts_set_name_cb(struct argp_state *state, const char *arg,
                                  struct bfc_opts *opts)
{
    struct bfc_set_delta *delta;
    int r;

    if (strlen(arg) == 0)
        argp_error(state, "--set-name can't be empty");

    delta = calloc(1, sizeof(*delta));
    if (!delta)
        argp_error(state, "failed to allocate set delta");
    delta->set_name = arg;
    delta->to_add = bf_list_default(NULL, NULL);
    delta->to_remove = bf_list_default(NULL, NULL);

    r = bf_list_add_tail(&opts->set_deltas, delta);
    if (r) {
        free(delta);
        argp_error(state, "failed to add set delta to list");
    }
};

static void _bfc_opts_set_add_cb(struct argp_state *state, const char *arg,
                                 struct bfc_opts *opts)
{
    struct bfc_set_delta *delta = _bfc_current_set_delta(opts);
    int r;

    if (!delta)
        argp_error(state, "--add requires a --set-name before it");
    if (strlen(arg) == 0)
        argp_error(state, "--add requires an element");

    r = bf_list_add_tail(&delta->to_add, (void *)arg);
    if (r)
        argp_error(state, "failed to add element to list");
};

static void _bfc_opts_set_remove_cb(struct argp_state *state, const char *arg,
                                    struct bfc_opts *opts)
{
    struct bfc_set_delta *delta = _bfc_current_set_delta(opts);
    int r;

    if (!delta)
        argp_error(state, "--remove requires a --set-name before it");
    if (strlen(arg) == 0)
        argp_error(state, "--remove requires an element");

    r = bf_list_add_tail(&delta->to_remove, (void *)arg);
    if (r)
        argp_error(state, "failed to add element to list");
};

static void _bfc_opts_dry_run(struct argp_state *state, const char *arg,
                              struct bfc_opts *opts)
{
    (void)state;
    (void)arg;

    opts->dry_run = true;
};

static void _bfc_opts_no_set_content(struct argp_state *state, const char *arg,
                                     struct bfc_opts *opts)
{
    (void)state;
    (void)arg;

    opts->no_set_content = true;
};

static struct bfc_opts_opt
{
    enum bfc_opts_option_id id;
    int key;
    const char *name;
    const char *arg;
    const char *doc;
    uint32_t rejects;
    void (*parser)(struct argp_state *state, const char *arg,
                   struct bfc_opts *opts);
} _bfc_options[] = {
    {
        .id = BFC_OPT_HELP,
        .key = 'h',
        .name = "help",
        .doc = "Print help",
        .parser = _bfc_opts_help,
    },
    {
        .id = BFC_OPT_USAGE,
        .key = BFC_OPT_LONG_FLAG_ONLY(BFC_OPT_USAGE),
        .name = "usage",
        .doc = "Print short usage message",
        .parser = _bfc_opts_usage,
    },
    {
        .id = BFC_OPT_VERSION,
        .key = 'V',
        .name = "version",
        .doc = "Print program version",
        .parser = _bfc_opts_version,
    },
    {
        .id = BFC_OPT_RULESET_FROM_STR,
        .key = 's',
        .name = "from-str",
        .arg = "STR",
        .doc = "String defining the ruleset",
        .rejects = BF_FLAGS(BFC_OPT_RULESET_FROM_FILE),
        .parser = _bfc_opts_from_str_cb,
    },
    {
        .id = BFC_OPT_RULESET_FROM_FILE,
        .key = 'f',
        .name = "from-file",
        .arg = "FILE",
        .doc = "File defining the ruleset",
        .rejects = BF_FLAGS(BFC_OPT_RULESET_FROM_STR),
        .parser = _bfc_opts_from_file_cb,
    },
    {
        .id = BFC_OPT_CHAIN_FROM_STR,
        .key = 's',
        .name = "from-str",
        .arg = "STRING",
        .doc = "String defining the chain",
        .rejects = BF_FLAGS(BFC_OPT_CHAIN_FROM_FILE),
        .parser = _bfc_opts_from_str_cb,
    },
    {
        .id = BFC_OPT_CHAIN_FROM_FILE,
        .key = 'f',
        .name = "from-file",
        .arg = "FILE",
        .doc = "File defining the chain",
        .rejects = BF_FLAGS(BFC_OPT_CHAIN_FROM_STR),
        .parser = _bfc_opts_from_file_cb,
    },
    {
        .id = BFC_OPT_CHAIN_NAME,
        .key = 'n',
        .name = "name",
        .arg = "NAME",
        .doc = "Name of the chain",
        .parser = _bfc_opts_chain_name_cb,
    },
    {
        .id = BFC_OPT_CHAIN_HOOK_OPTS,
        .key = 'o',
        .name = "option",
        .arg = "HOOKOPT=VALUE",
        .doc = "Hook option to attach the chain",
        .parser = _bfc_opts_chain_hook_opts_cb,
    },
    {
        .id = BFC_OPT_SET_NAME,
        .key = 'S',
        .name = "set-name",
        .arg = "NAME",
        .doc = "Name of the set to update. Can be specified multiple times: "
               "each occurrence starts a new set, and the --add and "
               "--remove options that follow it apply to that set.",
        .parser = _bfc_opts_set_name_cb,
    },
    {
        .id = BFC_OPT_SET_ADD,
        .key = 'A',
        .name = "add",
        .arg = "ELEMENT",
        .doc = "Element to add to the set started by the last --set-name. "
               "Can be specified multiple times.",
        .parser = _bfc_opts_set_add_cb,
    },
    {
        .id = BFC_OPT_SET_REMOVE,
        .key = 'R',
        .name = "remove",
        .arg = "ELEMENT",
        .doc = "Element to remove from the set started by the last "
               "--set-name. Can be specified multiple times.",
        .parser = _bfc_opts_set_remove_cb,
    },
    {
        .id = BFC_OPT_DRY_RUN,
        .key = 'd',
        .name = "dry-run",
        .arg = NULL,
        .doc = "dry-run",
        .parser = _bfc_opts_dry_run,
    },
    {
        .id = BFC_OPT_NO_SET_CONTENT,
        .key = BFC_OPT_LONG_FLAG_ONLY(BFC_OPT_NO_SET_CONTENT),
        .name = "no-set-content",
        .arg = NULL,
        .doc = "Omit set elements from the output, print only the element "
               "count.",
        .parser = _bfc_opts_no_set_content,
    },
};

#define _BF_OPT_ERR_MSG_LEN 256

static error_t _bfc_opts_cmd_parser(int key, char *arg,
                                    struct argp_state *state)
{
    struct bfc_opts *opts = state->input;
    const struct bfc_opts_cmd *cmd = opts->cmd;

    // When all the options have been processed, ensure they are valid
    if (key == ARGP_KEY_END) {
        char msg[_BF_OPT_ERR_MSG_LEN];
        bool error = false;

        strcpy(msg, "missing required option(s): ");

        /* Go through all the options, if any of them is required for the
         * current command but unset, error out.
         * If the required option is incompatible with another option and this
         * other option is set, do not error out. */
        for (enum bfc_opts_option_id id = 0; id < _BFC_OPT_MAX; ++id) {
            const struct bfc_opts_opt *opt;

            // Option is not required by the command
            if (!(opts->cmd->required_opts & BF_FLAG(id)))
                continue;

            opt = &_bfc_options[id];

            // If the option is set, skip
            if (opts->set_opts & BF_FLAG(id))
                continue;

            // If an incompatible option is set, we're good
            if (opts->set_opts & opt->rejects)
                continue;

            (void)snprintf(&msg[strlen(msg)], _BF_OPT_ERR_MSG_LEN - strlen(msg),
                           "%s--%s", error ? ", " : "", opt->name);
            error = true;
        }

        if (error)
            argp_error(state, "%s", msg);

        /* Iterate over the set options, if it is incompatible with another set
         * option, error out. */
        for (enum bfc_opts_option_id id = 0; id < _BFC_OPT_MAX; ++id) {
            const struct bfc_opts_opt *opt = &_bfc_options[id];

            // Skip if option is not set
            if (!(opts->set_opts & BF_FLAG(id)))
                continue;

            // Check every option and find which incompatible one is set
            for (enum bfc_opts_option_id compat_id = 0;
                 compat_id < _BFC_OPT_MAX; ++compat_id) {
                const struct bfc_opts_opt *compat_opt =
                    &_bfc_options[compat_id];

                // Skip if option is not set or not incompatible
                if (!(opt->rejects & BF_FLAG(compat_id)) ||
                    !(opts->set_opts & BF_FLAG(compat_id)))
                    continue;

                argp_error(state, "option --%s is incompatible with --%s",
                           opt->name, compat_opt->name);
            }
        }

        return 0;
    }

    for (int i = 0; i < _BFC_OPT_MAX; ++i) {
        struct bfc_opts_opt *opt = &_bfc_options[i];

        // Ignore options that are not supported by this command
        if (!(cmd->valid_opts & BF_FLAG(i)) || key != opt->key)
            continue;

        opt->parser(state, arg, opts);
        opts->set_opts |= BF_FLAG(i);

        return 0;
    }

    return ARGP_ERR_UNKNOWN;
}

void bfc_opts_clean(struct bfc_opts *opts)
{
    assert(opts);

    bf_hookopts_clean(&opts->hookopts);
    bf_list_foreach (&opts->set_deltas, node) {
        struct bfc_set_delta *delta = bf_list_node_get_data(node);

        bf_list_clean(&delta->to_add);
        bf_list_clean(&delta->to_remove);
        free(delta);
    }
    bf_list_clean(&opts->set_deltas);
}

#define _BFC_NAME_LEN (PATH_MAX + 32)
static char _bfc_name[_BFC_NAME_LEN] = {};

int bfc_opts_parse(struct bfc_opts *opts, int argc, char **argv)
{
    static const struct argp_option options[] = {
        BFC_HELP_SECTION(BFC_OBJECT_RULESET),
        BFC_HELP_ENTRY(BFC_ACTION_SET,
                       "Set the current ruleset, replace any existing rule"),
        BFC_HELP_ENTRY(BFC_ACTION_GET, "Print the current ruleset"),
        BFC_HELP_ENTRY(BFC_ACTION_FLUSH, "Flush (drop) the current ruleset"),
        BFC_HELP_SECTION(BFC_OBJECT_CHAIN),
        BFC_HELP_ENTRY(
            BFC_ACTION_SET,
            "Set a new chain, replace any existing chain with the same name, attach if required"),
        BFC_HELP_ENTRY(BFC_ACTION_GET, "Print an existing chain"),
        BFC_HELP_ENTRY(BFC_ACTION_LOGS, "Print the logged packets"),
        BFC_HELP_ENTRY(BFC_ACTION_LOAD, "Load a new chain, do not attach it"),
        BFC_HELP_ENTRY(BFC_ACTION_ATTACH, "Attach a loaded chain"),
        BFC_HELP_ENTRY(BFC_ACTION_UPDATE, "Update an existing chain"),
        BFC_HELP_ENTRY(BFC_ACTION_UPDATE_SET, "Update a set in a chain"),
        BFC_HELP_ENTRY(BFC_ACTION_FLUSH, "Remove a chain"),
        {
            .name = "no-iptables",
            .key = BFC_OPT_LONG_FLAG_ONLY(_BFC_DEPRECATED_NO_IPTABLES),
            .doc = "DEPRECATED. Disable iptables support",
            .group = -1,
        },
        {
            .name = "no-nftables",
            .key = BFC_OPT_LONG_FLAG_ONLY(_BFC_DEPRECATED_NO_NFTABLES),
            .doc = "DEPRECATED. Disable nftables support",
            .group = -1,
        },
        {
            .name = "no-cli",
            .key = BFC_OPT_LONG_FLAG_ONLY(_BFC_DEPRECATED_NO_CLI),
            .doc = "DEPRECATED. Disable CLI support",
            .group = -1,
        },
        {
            .name = "with-bpf-token",
            .key = 't',
            .doc =
                "Use a BPF token with the bpf() system calls. The token is created from the bpffs instance specified by --bpffs-path.",
            .group = -1,
        },
        {
            .name = "bpffs-path",
            .key = 'b',
            .arg = "BPFFS_PATH",
            .doc =
                "Path to the bpffs to pin the BPF objects into. Defaults to /sys/fs/bpf.",
            .group = -1,
        },
        {
            .name = "verbose",
            .key = 'v',
            .arg = "VERBOSE_FLAG",
            .doc = "Verbose flags to enable. Can be used more than once.",
            .group = -1,
        },
        {
            .name = "help",
            .key = 'h',
            .group = -1,
            .doc = "Print help",
        },
        {
            .name = "usage",
            .key = BFC_OPT_LONG_FLAG_ONLY(BFC_OPT_USAGE),
            .group = -1,
            .doc = "Print short usage message",
        },
        {
            .name = "version",
            .key = 'V',
            .group = -1,
            .doc = "Print program version",
        },
        {0},
    };
    static const struct argp parser = {
        .options = options,
        .parser = _bfc_opts_parser,
        .args_doc = "OBJECT ACTION",
        .doc =
            "Configure bpfilter chains and filtering rules.\v"
            "Examples:\n"
            "  # Set a ruleset from file\n"
            "  bfcli ruleset set --from-file myruleset.bf\n\n"
            "  # Create an XDP chain\n"
            "  bfcli chain set --from-str \"chain my_xdp_chain BF_HOOK_XDP ACCEPT rule (ip4.saddr) in {192.168.1.1} ACCEPT\"\n\n"
            "  # Get current ruleset\n"
            "  bfcli ruleset get\n\n"
            "  # Flush all rules\n"
            "  bfcli ruleset flush\n",
    };
    struct argp_option suboptions[_BFC_OPT_MAX + 1] = {};
    struct argp subparser = {.parser = _bfc_opts_cmd_parser};
    int suboptions_idx = 0;
    int r;

    r = argp_parse(&parser, argc, argv, ARGP_IN_ORDER | ARGP_NO_HELP, NULL,
                   opts);
    if (r)
        return r;

    for (int i = 0; i < _BFC_OPT_MAX; ++i) {
        if (opts->cmd->valid_opts & BF_FLAG(i)) {
            suboptions[suboptions_idx++] = (struct argp_option) {
                .name = _bfc_options[i].name,
                .key = _bfc_options[i].key,
                .arg = _bfc_options[i].arg,
                .doc = _bfc_options[i].doc,
            };
        }
    }

    subparser.options = !opts->cmd->valid_opts ? NULL : suboptions;
    subparser.doc = opts->cmd->doc;

    (void)snprintf(_bfc_name, _BFC_NAME_LEN, "%s %s %s", argv[0],
                   bfc_object_to_str(opts->object),
                   bfc_action_to_str(opts->action));
    argv[_bfc_action_argv_idx] = _bfc_name;
    argc -= _bfc_action_argv_idx;
    argv += _bfc_action_argv_idx;

    r = argp_parse(&subparser, argc, argv, ARGP_NO_HELP, NULL, opts);
    if (r)
        return r;

    return 0;
}
