import pytest

from huntkit.godmode.traffic.importers import parse_burp, parse_har
from huntkit.godmode.traffic.intel import (
    ParamRule,
    ParamStat,
    _has_credentials,
    _rule_matches,
    build_endpoints,
    hints_for,
    known_hints,
    param_findings,
)
from huntkit.godmode.traffic.model import COOKIE, Exchange, Param
from huntkit.godmode.traffic.redact import MASK
from huntkit.godmode.traffic.templating import classify_segment, template_path

from .traffic_fixtures import sample_burp, sample_har


@pytest.mark.parametrize(
    ("segment", "kind"),
    [
        ("1042", "int"),
        ("3f2b8c1e-1a2b-4c3d-8e9f-0a1b2c3d4e5f", "uuid"),
        ("2026-12-09", "date"),
        ("bob@acme.com", "email"),
        ("deadbeefdeadbeef", "hex"),
        ("aB3dE5gH7jK9mN1pQ3sT", "token"),
        ("orders", None),
        ("v2", None),
    ],
)
def test_classify_segment(segment, kind):
    assert classify_segment(segment) == kind


def test_template_path():
    assert template_path("/api/users/1042/orders")[0] == "/api/users/{int}/orders"
    templated, found = template_path("/42/x")
    assert templated == "/{int}/x"
    assert found[0].name == "segment1_int"
    assert template_path("")[0] == "/"
    assert template_path("/")[0] == "/"
    _, (var,) = template_path("/users/1042")
    assert (var.index, var.kind, var.name, var.value) == (2, "int", "users_int", "1042")


def test_build_endpoints_merges_templated_paths():
    endpoints = build_endpoints(parse_burp(sample_burp()))
    keys = [e.key for e in endpoints]
    assert "GET https://app.acme.com/api/users/{int}/orders" in keys
    orders = next(e for e in endpoints if e.template == "/api/users/{int}/orders")
    assert orders.hits == 2
    assert orders.statuses == {200, 404}
    assert orders.mimes == {"HTML"}
    assert set(orders.params) == {"users_int", "sort"}
    assert sorted(orders.params["users_int"].samples) == ["1042", "77"]
    assert orders.params["sort"].reflected
    data = orders.to_dict()
    assert data["statuses"] == [200, 404]
    sort = next(p for p in data["params"] if p["name"] == "sort")
    assert sort["hints"] == ["sqli", "xss"]


def test_hints_cover_the_catalog():
    endpoints = build_endpoints(parse_burp(sample_burp()) + parse_har(sample_har()))
    found = {(f.param, f.hint) for f in param_findings(endpoints)}
    assert ("users_int", "idor") in found
    assert ("user.id", "idor") in found
    assert ("redirect", "ssrf") in found  # value is a URL
    assert ("next", "open-redirect") in found
    assert ("next", "lfi") in found  # value "/home" looks like a path
    assert ("q", "sqli") in found and ("q", "xss") in found
    only = param_findings(endpoints, "idor")
    assert only and all(f.hint == "idor" for f in only)


def test_rule_edge_cases():
    stat = ParamStat("template")
    stat.add("query", "x", False)
    assert [r.hint for r in hints_for(stat)] == ["lfi", "ssti"]
    masked = ParamStat("anything")
    masked.add("cookie", MASK, False)
    assert hints_for(masked) == []
    assert not _rule_matches(ParamRule("x", "empty"), masked)
    many = ParamStat("p")
    for v in ("1", "2", "3", "4"):
        many.add("query", v, False)
    assert many.samples == ["1", "2", "3"] and many.seen == 4
    assert [r.hint for r in hints_for(many)] == ["idor"]


def test_idor_names_and_cookie_only_params():
    def hints(name, location="query", value="x"):
        stat = ParamStat(name)
        stat.add(location, value, False)
        return [r.hint for r in hints_for(stat)]

    assert hints("userId") == ["idor"]
    assert hints("account_id") == ["idor"]
    assert hints("ID") == ["idor"]
    assert hints("sid") == []
    assert hints("theme", "cookie", MASK) == []
    assert hints("id", "cookie", "5") == []


def _ex(path, headers=(), params=()):
    return Exchange(
        source="burp",
        method="GET",
        url=f"https://a.acme.com{path}",
        scheme="https",
        host="a.acme.com",
        port=443,
        path=path,
        status=200,
        mime="JSON",
        request_headers=tuple(headers),
        request_body="",
        response_headers=(),
        response_length=0,
        params=tuple(params),
    )


def test_endpoints_flag_credentialed_requests():
    pub = _ex("/public")
    bearer = _ex("/me", headers=[("Authorization", "[REDACTED]")])
    cookie_param = _ex("/cart", params=[Param("session", COOKIE, "[REDACTED]")])
    assert not _has_credentials(pub)
    assert _has_credentials(bearer) and _has_credentials(cookie_param)
    eps = {e.template: e for e in build_endpoints([pub, bearer, cookie_param])}
    assert eps["/public"].authed is False
    assert eps["/me"].authed is True and eps["/cart"].authed is True
    assert eps["/me"].to_dict()["authed"] is True


def test_known_hints():
    assert known_hints() == sorted(["idor", "lfi", "open-redirect", "sqli", "ssrf", "ssti", "xss"])
