"""Format dependency audit results as SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

import pip_audit._fix as fix
import pip_audit._service as service
from pip_audit import __version__

from .interface import VulnerabilityFormat, vuln_id_url


def _message(text: str) -> dict[str, str]:
    """Escape literal braces in SARIF message strings."""
    return {"text": text.replace("{", "{{").replace("}", "}}")}


class SarifFormat(VulnerabilityFormat):
    """Emit one SARIF rule per advisory and one result per affected dependency."""

    def __init__(self, output_desc: bool, output_aliases: bool) -> None:
        """Configure optional advisory descriptions and alias IDs."""
        self.output_desc = output_desc
        self.output_aliases = output_aliases

    @property
    def is_manifest(self) -> bool:
        """Emit a complete SARIF log even when there are no findings."""
        return True

    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:
        """Separate audit findings from warnings about skipped dependencies."""
        rules: dict[str, dict[str, str]] = {}
        findings = []
        warnings = []
        fixes_by_dep = {item.dep: item for item in fixes}

        for dep, vulns in result.items():
            name = dep.canonical_name
            if isinstance(dep, service.SkippedDependency):
                warnings.append(
                    {"level": "warning", "message": _message(f"Skipped {name}: {dep.skip_reason}")}
                )
                continue

            assert isinstance(dep, service.ResolvedDependency)
            applied = fixes_by_dep.get(dep)
            for vuln in vulns:
                rules[vuln.id] = {"id": vuln.id, "helpUri": vuln_id_url(vuln.id)}
                properties: dict[str, Any] = {
                    "package": name,
                    "version": str(dep.version),
                    "fixVersions": [str(v) for v in vuln.fix_versions],
                }
                if self.output_aliases:
                    properties["aliases"] = sorted(vuln.aliases)
                if isinstance(applied, fix.ResolvedFixVersion):
                    properties["fixedVersion"] = str(applied.version)
                elif isinstance(applied, fix.SkippedFixVersion):
                    properties["fixSkipReason"] = applied.skip_reason

                text = f"{name} {dep.version} is affected by {vuln.id}."
                if self.output_desc and vuln.description:
                    text += f" {vuln.description}"

                # The dependency model does not provide manifest paths or line numbers.
                location = {"name": name, "kind": "module"}
                findings.append(
                    {
                        "ruleId": vuln.id,
                        "message": _message(text),
                        "locations": [{"logicalLocations": [location]}],
                        "properties": properties,
                    }
                )

        driver = {"name": "pip-audit", "version": __version__, "rules": list(rules.values())}
        run = {
            "tool": {"driver": driver},
            "results": findings,
            "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": warnings}],
        }
        return json.dumps({"version": "2.1.0", "runs": [run]})
