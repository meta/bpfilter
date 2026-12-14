/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#pragma once

#include <memory>
#include <tuple>
#include <vector>
#include "bpfilter/core/list.h"

extern "C" {
#include <bpfilter/chain.h>
#include <bpfilter/hook.h>
#include <bpfilter/limit.h>
#include <bpfilter/verdict.h>
}

#include "Rule.hpp"
#include "Set.hpp"

namespace bf
{

class Chain
{
private:
    struct deleter
    {
        void operator()(bf_chain *ptr)
        {
            bf_chain_free(&ptr);
        }
    };

    std::string _name;
    bf_hook _hook;
    bf_verdict _policy;
    std::vector<Set> _sets;
    std::vector<Rule> _rules;
    std::vector<bf_ratelimit> _limits;

public:
    Chain(std::string name, bf_hook hook, bf_verdict policy,
          std::vector<Set> sets = {}, std::vector<Rule> rules = {}):
        _name {std::move(name)},
        _hook {hook},
        _policy {policy},
        _sets {std::move(sets)},
        _rules {std::move(rules)}
    {}

    [[nodiscard]] std::string name() const
    {
        return _name;
    }

    [[nodiscard]] bf_hook hook() const
    {
        return _hook;
    }

    void set_hook(bf_hook hook)
    {
        _hook = hook;
    }

    /**
     * @brief Add a ratelimit to the chain.
     *
     * @param limit Amount of packets allowed per `duration`.
     * @param duration Duration of the ratelimit window, in nanoseconds.
     * @return Index of the ratelimit in the chain, to be used as the payload
     *         of a `BF_MATCHER_META_LIMIT` matcher.
     */
    uint32_t addLimit(uint32_t limit, uint32_t duration = BF_TIME_S)
    {
        _limits.push_back({.limit = limit, .duration = duration});

        return static_cast<uint32_t>(_limits.size() - 1);
    }

    Chain &operator<<(Rule &&rule)
    {
        _rules.push_back(std::move(rule));

        return *this;
    }

    Chain &operator<<(Rule &rule)
    {
        _rules.push_back(rule);

        return *this;
    }

    Chain &operator<<(Set &&set)
    {
        _sets.push_back(set);

        return *this;
    }

    Chain &operator<<(Set &set)
    {
        _sets.push_back(set);

        return *this;
    }

    [[nodiscard]] std::unique_ptr<bf_chain, deleter> get() const
    {
        struct bf_chain *chain;

        int r = bf_chain_new(&chain, _name.c_str(), _hook, _policy, nullptr,
                             nullptr, nullptr);
        if (r != 0)
            throw std::runtime_error("failed to create bf_chain");

        std::unique_ptr<bf_chain, deleter> owned(chain);

        for (const Set &set: _sets) {
            if (bf_set_is_anonymous(set.ref().get()))
                continue;

            auto bfset = set.get();
            r = bf_chain_add_set(chain, bfset.get());
            if (r != 0) {
                throw std::runtime_error("failed to add bf_set to bf_chain");
            }

            std::ignore = bfset.release();
        }

        for (const bf_ratelimit &limit: _limits) {
            struct bf_ratelimit *bflimit = nullptr;

            r = bf_ratelimit_new(&bflimit, limit.limit, limit.duration);
            if (r != 0)
                throw std::runtime_error("failed to create bf_ratelimit");

            r = bf_list_push(&chain->limits, (void **)&bflimit);
            if (r != 0) {
                bf_ratelimit_free(&bflimit);
                throw std::runtime_error(
                    "failed to add bf_ratelimit to bf_chain");
            }
        }

        for (const Rule &rule: _rules) {
            auto bfrule = rule.get(chain);
            r = bf_chain_add_rule(chain, bfrule.get());
            if (r != 0) {
                throw std::runtime_error("failed to add bf_rule to bf_chain");
            }

            std::ignore = bfrule.release();
        }

        return owned;
    }
};

} // namespace bf
