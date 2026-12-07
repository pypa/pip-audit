## Summary

`JsonFormat._format_vuln()` emitted `list(vuln.aliases)` from a `set`, so the order of aliases in JSON output depended on hash randomization. Two audits of the same inputs could produce byte-different JSON, which breaks diff-based CI checks and cached results. This PR sorts aliases before serialization.

## TDD evidence

`test_json_aliases_are_sorted` was written first and failed with `['GHSA-xxxx-xxxx-xxxx', ...] != ['CVE-2026-0001', ...]`; after the one-line change it passes.

```
.venv/bin/python -m pytest test/format/ -q
37 passed in 0.24s
.venv/bin/python -m pytest -q --ignore=test/service/test_esms.py
218 passed, 2 warnings in 272.10s
.venv/bin/ruff check pip_audit/_format/json.py test/format/test_json_alias_order.py
All checks passed!
```

The four excluded `test/service/test_esms.py` tests require live network access to Ecosyste.ms and fail in this environment with `ServiceError`, unrelated to this change.

## Checklist

- [x] Regression test written first (RED observed)
- [x] Full suite run except known network-dependent tests
- [x] CHANGELOG updated under Unreleased / Fixed
- [x] No new dependencies; no CLI changes
