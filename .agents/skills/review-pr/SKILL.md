---
name: review-pr
description: Review a bpfilter GitHub pull request by number or URL with the LangGraph workflow and share its live browser canvas.
allowed-tools: Bash(uv run --script tools/review/review-pr *), Read
---

Run `uv run --script tools/review/review-pr PR_NUMBER --web` from the repository root in a session that can stay running. For a GitHub URL, extract its PR number and pass `--repo OWNER/REPO` if it differs from the default repository.

Share the printed canvas URL as soon as it is available. The workflow gathers GitHub CI results and dispatches specialists. Wait for the Markdown report on stdout and return it to the user. Keep the canvas available after the report is ready.

See the [workflow guide](../../../tools/review/README.md) for requirements and output details. Post to GitHub only when the user explicitly requests it.
