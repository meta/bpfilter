# Review rendered HTML

Run the review with `uv`, an authenticated Claude Code CLI, and Playwright's
headless Chromium. Install the browser once with the following command.

```sh
uv tool run --python 3.14 --from 'playwright>=1.55,<2' playwright install --only-shell chromium
```

Pass one or more local HTML files. Use `--web` to inspect steps, findings,
and model usage in the same read-only canvas as the PR review.

```sh
uv run --script tools/review/review-html build/doc/html/index.html --web > html-review.md
```

The command opens each page in sandboxed Chromium at desktop and mobile widths. It
captures screenshots, rendered text, headings, horizontal overflow, missing
image alt attributes, and browser errors. Pages up to 2,400 pixels tall get
full-page captures. Taller pages get the first viewport. Claude reviews the
screenshots and browser evidence for each file. The report goes to stdout.

The browser opens files via `file://`. Pages that require an HTTP origin can
behave differently. This review covers the initial render and uses no clicks,
forms, or other interaction. The canvas remains open until Ctrl+C.
