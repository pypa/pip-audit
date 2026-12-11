from __future__ import annotations

import json
from datetime import datetime

import pretend  # type: ignore
import pytest
from packaging.version import Version
from requests.exceptions import ConnectTimeout, HTTPError

import pip_audit._service as service


def get_mock_session(func):
    class MockSession:
        def __init__(self, create_response):
            self.create_response = create_response

        def post(self, url, **kwargs):
            return self.create_response()

    return MockSession(func)


def test_osv_pagination(monkeypatch, tmp_path):
    dep = service.ResolvedDependency("Test_Pkg", Version("1.0.0"))
    payloads = iter(
        [
            {
                "vulns": [
                    {
                        "id": "CVE-2026-0001",
                        "aliases": ["GHSA-first"],
                        "summary": "first page",
                        "published": "2026-01-01T00:00:00Z",
                        "affected": [
                            {
                                "package": {"name": "test-pkg", "ecosystem": "PyPI"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.0.1"}]}],
                            }
                        ],
                    }
                ],
                "next_page_token": "second-page",
            },
            {"next_page_token": "third-page"},
            {
                "vulns": [
                    {
                        "id": "CVE-2026-0002",
                        "summary": "last page",
                        "affected": [
                            {
                                "package": {"name": "test-pkg", "ecosystem": "PyPI"},
                                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.0.2"}]}],
                            }
                        ],
                    }
                ]
            },
            {},
        ]
    )

    def post(**kwargs):
        payload = next(payloads)
        return pretend.stub(raise_for_status=lambda: None, json=lambda: payload)

    session = pretend.stub(post=pretend.call_recorder(post))
    caching_session = pretend.call_recorder(lambda *a, **kw: session)
    monkeypatch.setattr(service.osv, "caching_session", caching_session)
    url = "https://osv.example.test/v1/query"
    osv = service.OsvService(cache_dir=tmp_path, timeout=17, osv_url=url)

    queried_dep, results = osv.query(dep)
    assert queried_dep is dep
    assert results == [
        service.VulnerabilityResult(
            id="CVE-2026-0001",
            description="first page",
            aliases={"GHSA-first"},
            fix_versions=[Version("1.0.1")],
            published=datetime(2026, 1, 1),
        ),
        service.VulnerabilityResult(
            id="CVE-2026-0002",
            description="last page",
            aliases=set(),
            fix_versions=[Version("1.0.2")],
        ),
    ]
    # Pagination state must not carry over to another dependency query.
    assert osv.query(dep) == (dep, [])
    assert caching_session.calls == [pretend.call(tmp_path, use_pip=False)]
    query = {"package": {"name": "test-pkg", "ecosystem": "PyPI"}, "version": "1.0.0"}
    assert session.post.calls == [
        pretend.call(url=url, data=json.dumps(query), timeout=17),
        pretend.call(url=url, data=json.dumps({**query, "page_token": "second-page"}), timeout=17),
        pretend.call(url=url, data=json.dumps({**query, "page_token": "third-page"}), timeout=17),
        pretend.call(url=url, data=json.dumps(query), timeout=17),
    ]


@pytest.mark.parametrize(
    "first_page, last_page",
    [
        ({"next_page_token": "next"}, {}),
        ({"vulns": [], "next_page_token": "next"}, {"vulns": []}),
        ({"vulns": [], "next_page_token": "next"}, {"next_page_token": ""}),
    ],
)
def test_osv_empty_pages(monkeypatch, first_page, last_page):
    payloads = iter([first_page, last_page])

    def post(**kwargs):
        payload = next(payloads)
        return pretend.stub(raise_for_status=lambda: None, json=lambda: payload)

    post = pretend.call_recorder(post)
    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)
    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    assert osv.query(dep) == (dep, [])
    assert len(post.calls) == 2


@pytest.mark.parametrize("last_page", [{}, {"vulns": []}, {"next_page_token": ""}])
def test_osv_empty_last_page_keeps_results(monkeypatch, last_page):
    payloads = iter(
        [
            {
                "vulns": [{"id": "fakeid", "affected": []}],
                "next_page_token": "next",
            },
            last_page,
        ]
    )

    def post(**kwargs):
        payload = next(payloads)
        return pretend.stub(raise_for_status=lambda: None, json=lambda: payload)

    post = pretend.call_recorder(post)
    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)
    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    _, results = osv.query(dep)
    assert [result.id for result in results] == ["fakeid"]
    assert len(post.calls) == 2


@pytest.mark.parametrize("error", [ConnectTimeout, HTTPError])
def test_osv_later_page_error(monkeypatch, error):
    payload = {
        "vulns": [{"id": "fakeid", "affected": []}],
        "next_page_token": "next",
    }
    first_response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    error_response = pretend.stub(raise_for_status=pretend.raiser(HTTPError))
    calls = []

    def post(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return first_response
        if error is ConnectTimeout:
            raise ConnectTimeout
        return error_response

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)
    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    # A failed later page must not return a successful partial audit.
    with pytest.raises(
        service.ConnectionError if error is ConnectTimeout else service.ServiceError
    ):
        osv.query(dep)
    assert len(calls) == 2


@pytest.mark.parametrize("tokens", [["next", "next"], ["first", "second", "first"]])
def test_osv_repeated_page_token(monkeypatch, tokens):
    payloads = iter(
        {"vulns": [{"id": "fakeid", "affected": []}], "next_page_token": token} for token in tokens
    )

    def post(**kwargs):
        payload = next(payloads)
        return pretend.stub(raise_for_status=lambda: None, json=lambda: payload)

    post = pretend.call_recorder(post)
    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)
    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    with pytest.raises(service.ServiceError, match="repeated pagination token"):
        osv.query(dep)
    assert len(post.calls) == len(tokens)


@pytest.mark.online
def test_osv():
    osv = service.OsvService()
    dep = service.ResolvedDependency("jinja2", Version("2.4.1"))
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter([dep]))
    )

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) > 0


@pytest.mark.online
def test_osv_uses_canonical_package_name():
    # OSV's API only recognizes canonicalized package names, so make sure
    # that our adapter is canonicalizing any dependencies passed into it.
    osv = service.OsvService()
    dep = service.ResolvedDependency("PyYAML", Version("5.3"))
    _, results = osv.query(dep)

    assert len(results) > 0


@pytest.mark.online
def test_osv_version_ranges():
    # Try a package with vulnerabilities that have an explicitly stated introduced and fixed
    # version
    osv = service.OsvService()
    dep = service.ResolvedDependency("ansible", Version("2.8.0"))
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter([dep]))
    )

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) > 0


@pytest.mark.online
def test_osv_multiple_pkg():
    osv = service.OsvService()
    deps: list[service.Dependency] = [
        service.ResolvedDependency("jinja2", Version("2.4.1")),
        service.ResolvedDependency("flask", Version("0.5")),
    ]
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter(deps))
    )

    assert len(results) == 2
    assert deps[0] in results and deps[1] in results

    assert len(results[deps[0]]) > 0
    assert len(results[deps[1]]) > 0


@pytest.mark.online
def test_osv_no_vuln():
    osv = service.OsvService()
    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter([dep]))
    )

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0


def test_osv_connection_error(monkeypatch):
    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", pretend.raiser(ConnectTimeout))

    dep = service.ResolvedDependency("jinja2", Version("2.4.1"))
    with pytest.raises(
        service.ConnectionError, match="Could not connect to OSV's vulnerability feed"
    ):
        dict(osv.query_all(iter([dep])))


def test_osv_error_response(monkeypatch):
    def raise_for_status():
        raise HTTPError

    response = pretend.stub(raise_for_status=pretend.call_recorder(raise_for_status))
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("jinja2", Version("2.4.1"))
    with pytest.raises(service.ServiceError):
        dict(osv.query_all(iter([dep])))

    assert len(post.calls) == 1
    assert len(response.raise_for_status.calls) == 1


def test_osv_skipped_dep():
    osv = service.OsvService()
    dep = service.SkippedDependency(name="foo", skip_reason="skip-reason")
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter([dep]))
    )

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0


@pytest.mark.parametrize("version", ["0.0.0", "2.0.0", "2.3.4"])
def test_osv_unsupported_schema_version(monkeypatch, version):
    logger = pretend.stub(warning=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(service.osv, "logger", logger)

    payload = {
        "vulns": [
            {"schema_version": version},
        ]
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert logger.warning.calls == [pretend.call(f"Unsupported OSV schema version: {version}")]

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0


@pytest.mark.parametrize(
    ["summary", "details", "description"],
    [
        ("fakesummary", "fakedetails", "fakesummary"),
        ("fakesummary\nanother line", "fakedetails", "fakesummary another line"),
        (None, "fakedetails", "fakedetails"),
        (None, "fakedetails\nanother line", "fakedetails another line"),
        (None, None, "N/A"),
    ],
)
def test_osv_vuln_description_fallbacks(monkeypatch, summary, details, description):
    payload = {
        "vulns": [
            {
                "id": "fakeid",
                "summary": summary,
                "details": details,
                "affected": [
                    {
                        "package": {"name": "foo", "ecosystem": "PyPI"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.0.1"}]}],
                    }
                ],
            }
        ],
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 1

    assert vulns[0].description == description


def test_osv_vuln_affected_missing(monkeypatch):
    logger = pretend.stub(warning=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(service.osv, "logger", logger)

    payload = {
        "vulns": [
            {
                "id": "fakeid",
                "summary": "fakesummary",
                "details": "fakedetails",
            }
        ],
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0

    assert logger.warning.calls == [
        pretend.call("OSV vuln entry 'fakeid' is missing 'affected' list")
    ]


def test_osv_vuln_ranges_missing(monkeypatch):
    # An affected entry with no 'ranges' key is valid per the OSV schema
    # (ranges is optional); pip-audit should not crash with a KeyError.
    payload = {
        "vulns": [
            {
                "id": "fakeid",
                "summary": "fakesummary",
                "details": "fakedetails",
                "affected": [
                    {
                        "package": {"name": "foo", "ecosystem": "PyPI"},
                        "versions": ["1.0.0"],
                    }
                ],
            }
        ],
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert len(results) == 1
    assert dep in results

    # No fix versions available without ranges, so the vuln is still reported
    # but with an empty fix_versions list (no KeyError raised).
    vulns = results[dep]
    assert len(vulns) == 1
    assert vulns[0].fix_versions == []


def test_osv_vuln_withdrawn(monkeypatch):
    logger = pretend.stub(debug=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(service.osv, "logger", logger)

    payload = {
        "vulns": [
            {
                "id": "fakeid",
                "withdrawn": "some-datetime",
            }
        ],
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0

    assert logger.debug.calls == [
        pretend.call("OSV vuln entry 'fakeid' marked as withdrawn at some-datetime")
    ]
