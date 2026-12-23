import json
from dataclasses import replace

from packaging.version import Version

from pip_audit import __version__
from pip_audit._cli import _parser
from pip_audit._format import SarifFormat
from pip_audit._service import ResolvedDependency


def test_sarif_cli():
    args = _parser().parse_args(["-f", "sarif", "--desc", "auto", "--aliases", "auto"])
    assert args.desc.to_bool(args.format)
    assert args.aliases.to_bool(args.format)
    assert isinstance(args.format.to_format(True, True), SarifFormat)


def test_sarif_empty():
    formatter = SarifFormat(True, True)
    assert formatter.is_manifest
    log = json.loads(formatter.format({}, []))
    assert log["version"] == "2.1.0"
    (run,) = log["runs"]
    assert run["results"] == []
    assert run["tool"]["driver"] == {"name": "pip-audit", "version": __version__, "rules": []}


def test_sarif_clean(no_vuln_data):
    run = json.loads(SarifFormat(True, True).format(no_vuln_data, []))["runs"][0]
    assert run["results"] == []
    assert run["invocations"] == [{"executionSuccessful": True, "toolExecutionNotifications": []}]


def test_sarif_findings(vuln_data):
    run = json.loads(SarifFormat(True, True).format(vuln_data, []))["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["VULN-0", "VULN-1", "VULN-2"]
    assert run["tool"]["driver"]["rules"][0]["helpUri"] == "https://osv.dev/vulnerability/VULN-0"
    first, second, third = run["results"]
    assert first["ruleId"] == "VULN-0"
    assert first["message"]["text"] == "foo 1.0 is affected by VULN-0. The first vulnerability"
    assert first["locations"] == [{"logicalLocations": [{"name": "foo", "kind": "module"}]}]
    assert first["properties"] == {
        "package": "foo",
        "version": "1.0",
        "fixVersions": ["1.1", "1.4"],
        "aliases": ["CVE-0000-00000"],
    }
    assert second["ruleId"] == "VULN-1"
    assert third["properties"]["fixVersions"] == []


def test_sarif_optional_fields(vuln_data):
    for desc in (True, False):
        for aliases in (True, False):
            log = json.loads(SarifFormat(desc, aliases).format(vuln_data, []))
            first = log["runs"][0]["results"][0]
            assert ("The first vulnerability" in first["message"]["text"]) is desc
            assert ("aliases" in first["properties"]) is aliases


def test_sarif_shared_rule(vuln_data):
    vuln = next(iter(vuln_data.values()))[0]
    deps = {ResolvedDependency(name, Version("1")): [vuln] for name in ["Foo_Bar", "other"]}
    run = json.loads(SarifFormat(True, True).format(deps, []))["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert [r["ruleId"] for r in run["results"]] == ["VULN-0", "VULN-0"]
    assert [r["properties"]["package"] for r in run["results"]] == ["foo-bar", "other"]


def test_sarif_literal_braces_and_alias_order(vuln_data):
    dep, vulns = next(iter(vuln_data.items()))
    vuln = replace(vulns[0], description="literal {0}", aliases={"Z", "A"})
    log = json.loads(SarifFormat(True, True).format({dep: [vuln]}, []))
    finding = log["runs"][0]["results"][0]
    assert finding["message"]["text"].endswith("literal {{0}}")
    assert finding["properties"]["aliases"] == ["A", "Z"]


def test_sarif_skipped_dependency(no_vuln_data_skipped_dep):
    run = json.loads(SarifFormat(True, True).format(no_vuln_data_skipped_dep, []))["runs"][0]
    assert run["results"] == []
    assert run["invocations"][0]["toolExecutionNotifications"] == [
        {"level": "warning", "message": {"text": "Skipped bar: skip-reason"}}
    ]


def test_sarif_fix_outcomes(vuln_data, skipped_fix_data):
    run = json.loads(SarifFormat(True, True).format(vuln_data, skipped_fix_data))["runs"][0]
    first, second, third = run["results"]
    assert first["properties"]["fixedVersion"] == second["properties"]["fixedVersion"] == "1.8"
    assert third["properties"]["fixSkipReason"] == "skip-reason"
    assert "fixedVersion" not in third["properties"]
