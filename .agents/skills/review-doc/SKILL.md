---
name: review-doc
description: Open an interactive browser review of rendered bpfilter documentation so the user can comment on text or code and iterate on fixes. Accept a documentation source path, built HTML file, or site directory.
---

Use the user's request as the target. An empty target opens the current worktree's docs home page. Build source docs using the [build guide](../../../doc/developers/build.rst). Use supplied built HTML directly.

Run `tools/review/review --html open PATH`, where `PATH` is the rendered file or the HTML site directory. For a named source page, use the whole site directory and add `--page` with its rendered path relative to that directory. For example, `doc/developers/agents/review/index.rst` renders to `developers/agents/review/index.html`. If the standard build omits the page, follow the [standalone rendering instructions](../../../tools/review/commits/README.md#review-a-page-omitted-from-the-docs-build).

Share the printed Review URL with its token. Tell the user to select text or code and choose **+ Comment**, or Alt-click a line.

1. Run `tools/review/review --html wait` until the reviewer submits comments or finishes the review.
2. Use the page path and quoted text to locate the source. Apply authorized fixes and rebuild the rendered output.
3. Reply to each thread with `tools/review/review --html reply --fixed ID TEXT` for a verified fix. Use `--html reply ID TEXT` when the thread needs an explanation or a decision.
4. Reopen the same HTML target and page, share the next round, and repeat until the user finishes.
