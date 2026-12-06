# Review tools

Use `review-pr` for a GitHub pull request, `review-html` for automated feedback on rendered pages, or [review](commits/README.md) to submit your own comments on commits or rendered documentation. The commands in this directory are extensionless launchers. The shared canvas implementation and its HTML live in `canvas/`.

## Review a GitHub pull request locally

Run the LangGraph workflow from a trusted bpfilter checkout. It requires `uv`,
an authenticated GitHub CLI, and an authenticated Claude Code CLI with
`--restricted` support. `uv` selects Python 3.12, 3.13, or 3.14 and installs
the workflow's dependencies.

```sh
uv run --script tools/review/review-pr 638
```

Use `--repo OWNER/REPO` if the PR targets a different repository.

The workflow captures the PR description, top-level comments, commit list,
and CI results in one GitHub snapshot. It fetches the diff by base and head
commit ID. A dispatcher uses the diff and the
[review guide](../../doc/developers/agents/review/index.rst) to select specialists and
give each one a focused question. They run in parallel before the general
review. The workflow prints the general review with its findings and
questions, then the checks reported by GitHub. Reviewers use the trusted
checkout for context. Its surrounding source may differ from the PR revision.

The terminal shows each step and specialist as it runs. The progress display
uses stderr, so redirect stdout to save the final Markdown report.

Add `--web` for a read-only browser canvas that listens on all IPv4 interfaces.
Open the printed URL from any device on the LAN. The URL uses the review machine's primary IPv4 address. It grants access to the outputs, including the PR diff. Share it with the intended reviewers. The canvas stays available after the review finishes. Press Ctrl+C to close it.

Select a step to see its output, elapsed time, and any error. When the review
ends, the canvas opens the general review, or the first failed step. `Copy`
copies the unrendered text of an output.

The header links to the pull request. It shows the counts of the failed,
pending, and passed checks, and the time the review has taken.

The first steps show what the reviewers read. The pull request step shows the
author, the branch, the review decision, and the base and head commits. Below
its description, it lists the commits, the linked issues, and the discussion.
The diff step shows one block for each file, with its added and removed lines.
A diff of more than 1,000 lines starts with every file closed. The checks step
groups the checks by result, and opens the failed and pending groups.

The dispatcher step lists each selected specialist with its question. Each reviewer returns its findings with a severity, its questions for the maintainer, and a report. A step card shows the counts, and the header shows the counts of the general review. The Markdown report and canvas show a Review process section when the run yields actionable improvements.

Agent steps show the estimated cost, API time, turns, and tokens when Claude
reports them. Expand `Tokens by kind and model` for the breakdown. The header
shows the estimated cost and the token count of the whole review. Select that
total for the run summary, which lists the cost and tokens of each agent step
and each model. The canvas also shows the run summary while no step is
selected.

## Use the canvas in another workflow

Keep `canvas/__init__.py` and `canvas/index.html` together. The server uses the Python standard library. Run this example from the repository root to display a completed two-step workflow.

```python
from tools.review.canvas import serve_canvas

with serve_canvas() as publish:
    publish({
        "title": "Package build",
        "steps": [
            {"id": "build", "label": "Build package", "status": "Done", "elapsed": 2.4},
            {"id": "verify", "label": "Verify package", "status": "Done", "elapsed": 0.6},
        ],
        "edges": [["build", "verify"]],
        "finished": True,
    }, {"verify": {"output": "Package verified."}})
    input("Press Enter to close the canvas. ")
```

Publish a fresh snapshot whenever the graph or its status changes. Supply a
title, stable step IDs, and edges as pairs of IDs. Set `finished` after the
last update. Use `Waiting`, `Running`, `Done`, `Failed`, `Skipped`, or `Stopped`
for status. Elapsed time is in seconds and may be omitted before a step starts.
The snapshot may also carry a `url`, which the title links to, and its own
`elapsed` time.

A step may carry model `metrics` as used by `review-pr`. The canvas totals the
metrics of all steps in the run summary. A step and the snapshot may carry
`badges`. A badge has an `icon`, a `text`, a `title`, and an optional `tone`:
`ok`, `warn`, `danger`, or `accent`. Icon names come from the symbols at the
end of `canvas/index.html`. An empty `badges` list keeps the badge line of a
step, so that its card has the same height before and after its badges arrive.

The optional details map is keyed by step ID. It accepts `output`, `error`,
`title`, `url`, and `question` as used by `review-pr`. Set `format` to
`markdown` or `diff` to render `output`. Other output is shown as plain text.
Markdown rendering covers headings, lists, tables, quotes, code, emphasis, and
`http` or `https` links. Other Markdown and all HTML stay visible as written.

The details also accept `facts` and `sections`. A fact has an `icon`, a
`label`, a `value`, and an optional `tone` and `title`. A section has a
`title`, a list of `items`, and an optional `open` flag. Set `open` to false
for a section that starts closed. An item has an optional `icon`, `tone`,
`title`, `meta`, `url`, and Markdown `body`.

The page keeps one state request open, and the server answers it when the
snapshot changes. The page fetches the details of a step when they change and
keeps them, so selecting a step needs no request.
