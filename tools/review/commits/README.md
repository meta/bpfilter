# Review commits or rendered HTML in a browser

Use `$review` in Codex or `/review` in Claude Code to review commits. Use `$review-doc` or `/review-doc` for rendered documentation. Use `$review-pr` or `/review-pr` for the [GitHub PR workflow](../README.md). The interactive launcher requires Git and Python 3.9 or later.

## Review commits

Open the commits on the current branch by default.

```sh
tools/review/review open
```

Pass individual commit references in the order you want to review them.

```sh
tools/review/review open HEAD~2 HEAD
```

Pass a range to review every commit in it and see the combined diff.

```sh
tools/review/review open BASE..HEAD
```

Open the printed **Review URL**, including its token. Choose a commit and select the comment button beside a diff or commit message line.

## Review rendered documentation

Run `$review-doc` in Codex or `/review-doc` in Claude Code to review the
current worktree's docs. Pass a source path to open that page directly.

```text
$review-doc doc/developers/agents/review/index.rst
```

Build the documentation for the worktree and open the generated HTML
directory to launch the tool directly. This mode works before you make a commit.

```sh
tools/review/review --html open build/doc/html
```

Use `--page` to start at a specific rendered page and retain the whole site.

```sh
tools/review/review --html open build/doc/html \
  --page developers/agents/review/index.html
```

1. Select rendered text or code and choose **+ Comment** beside the selection.
2. Alt-click a rendered line to comment on that line.
3. Follow a comment link in the sidebar to jump to its selection and open the thread on the page. A comment icon opens the same thread and stays in the page until you resolve it.

Pass the directory containing `index.html` to include linked pages and local
assets. You can also pass a standalone HTML file. The reviewer keeps the page
path and selected text with each comment. Keep the rendered output available
while the reviewer has the page open.

In commit mode, `open --docs REV DIRECTORY` still attaches a preview and
commit-level documentation thread to a specific revision.

### Review a page omitted from the docs build

After the standard build configures Sphinx and generates Doxygen XML, render the docs to a separate review directory. Pass that directory to the reviewer with the page you want to open.

```sh
cmake --build build --target doc
review_sphinx=$(sed -n 's/^SPHINX_BIN:FILEPATH=//p' build/CMakeCache.txt)
"$review_sphinx" -b html -W -c build/doc doc build/review-html
tools/review/review --html open build/review-html \
  --page developers/agents/review/index.html
```

## Submit a review

The reviewer stores commit and HTML comments separately under the Git directory. Use `tools/review/review wait` for a commit review or `tools/review/review --html wait` for HTML. The command returns the action and threads when the reviewer submits the round. Use the same mode with `reply` and `stop`.

After applying fixes, reply to the threads and reopen the same target to start the next round at the same URL. Use **Finish review** to submit a round with no comments for the agent.
