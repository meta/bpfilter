---
name: review
description: Open an interactive browser review of local commits so the user can comment on diffs and commit messages and iterate on fixes. Accept a list of commit references or a range. Default to the current branch's commits.
---

Run `tools/review/review open` for the current branch. Pass each named commit as a separate argument in the user's order, or pass one range such as `BASE..HEAD`. Share the printed Review URL with its token. Tell the user if the commit review omits current edits.

1. Run `tools/review/review wait` until the reviewer submits comments or finishes the review.
2. Apply authorized fixes and verify the affected behavior. Follow the repository's commit rules. Ask before rewriting pushed commits or commits outside the current branch.
3. Reply to each thread with `tools/review/review reply --fixed ID TEXT` for a verified fix. Use `reply ID TEXT` when the thread needs an explanation or a decision.
4. Reopen the same selection with `tools/review/review open`. Update any explicit references to their rewritten commits. Share the next round and repeat until the user finishes.

If the reviewer requests an agent first pass, apply the repository review guide and add findings with `tools/review/review note FILE`. Follow the [browser controls](../../../tools/review/commits/README.md) when needed. Publish a pull request only when the user explicitly authorizes it.
