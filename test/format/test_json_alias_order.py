"""Regression test: JSON output must be deterministic regardless of set iteration order."""

import json

from packaging.version import Version

import pip_audit._format as format
import pip_audit._service as service


def test_json_aliases_are_sorted():
    dep = service.ResolvedDependency(name="foo", version=Version("1.0"))
    vuln = service.VulnerabilityResult(
        id="VULN-0",
        description="test",
        fix_versions=[],
        aliases={"CVE-2026-0002", "CVE-2026-0001", "GHSA-xxxx-xxxx-xxxx"},
    )
    output = format.JsonFormat(False, True).format({dep: [vuln]}, [])
    assert json.loads(output)["dependencies"][0]["vulns"][0]["aliases"] == [
        "CVE-2026-0001",
        "CVE-2026-0002",
        "GHSA-xxxx-xxxx-xxxx",
    ]
