"""Regression tests: text embedded in Markdown table cells must stay in one cell."""

from packaging.version import Version

import pip_audit._format as format
import pip_audit._service as service


def _dep(name="foo"):
    return service.ResolvedDependency(name=name, version=Version("1.0"))


def test_markdown_escapes_pipe_in_vulnerability_description():
    dep = _dep()
    data = {
        dep: [
            service.VulnerabilityResult(
                id="VULN-0",
                description="shell | injection",
                fix_versions=[],
                aliases=set(),
            )
        ]
    }
    output = format.MarkdownFormat(True, False).format(data, [])
    assert r"shell \| injection" in output
    # The final row still has exactly four unescaped cell separators.
    assert output.splitlines()[-1].count(" | ") == 4


def test_markdown_escapes_pipe_in_skipped_dependency_reason():
    dep = service.SkippedDependency(name="bar", skip_reason="broken | reason")
    output = format.MarkdownFormat(False, False).format({dep: []}, [])
    assert r"broken \| reason" in output
    # The data row still has exactly one unescaped cell separator.
    assert output.splitlines()[-1].count(" | ") == 1
