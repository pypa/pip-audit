## Summary

`MarkdownFormat` interpolated advisory-controlled text directly into Markdown table cells. A description, alias, or skip reason containing `|` silently created extra columns, and a newline broke the table entirely. This PR adds a small `_escape_cell()` helper and applies it to every dynamic cell value.

Before:
```
Name | Version | ID | Fix Versions | Description
--- | --- | --- | --- | ---
[foo](...) | 1.0 | [VULN-0](...) |  | shell | injection
```
After: the description stays in one cell as `shell \| injection`; newlines render as `<br>`.

## TDD evidence

Two regression tests were written first and observed failing with the expected assertion errors, then the implementation made them pass:

- `test_markdown_escapes_pipe_in_vulnerability_description` — RED: `AssertionError: 'shell \| injection' not in ...`; GREEN: pass.
- `test_markdown_escapes_pipe_in_skipped_dependency_reason` — RED: `AssertionError: 'broken \| reason' not in ...`; GREEN: pass.

Verification run:
```
.venv/bin/python -m pytest test/format/ -q
38 passed in 0.26s
.venv/bin/ruff check pip_audit/_format/markdown.py test/format/test_markdown_escaping.py
All checks passed!
```

Full suite: **239 passed, 4 failed**. The four failures are the existing `test/service/test_esms.py` tests, which require network access to the Ecosyste.ms feed and raise `ServiceError` here; they are unrelated to this change and fail identically without it.

## Checklist

- [x] Tests written first (RED observed)
- [x] Full suite run and failures investigated
- [x] CHANGELOG updated under Unreleased / Fixed
- [x] No new dependencies; no CLI changes
