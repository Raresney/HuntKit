import json

import pytest

from huntkit.godmode.traffic import importers
from huntkit.godmode.traffic.importers import (
    TrafficImportError,
    detect_format,
    parse_burp,
    parse_export,
    parse_har,
    read_export,
)
from huntkit.godmode.traffic.model import Exchange
from huntkit.godmode.traffic.redact import MASK

from .traffic_fixtures import (
    GH_TOKEN,
    burp_doc,
    burp_item,
    har_doc,
    har_entry,
    sample_burp,
    sample_har,
)


def test_burp_sample_parses_and_redacts():
    exchanges = parse_burp(sample_burp())
    assert [e.host for e in exchanges] == [
        "app.acme.com",
        "app.acme.com",
        "app.acme.com",
        "evil.example",
    ]
    login, user, other, _ = exchanges
    assert login.method == "POST" and login.status == 302
    assert "hunter2" not in json.dumps(login.to_dict())
    assert ("Set-Cookie", f"sid={MASK}; Path=/; Secure") in login.response_headers
    assert user.status == 200 and user.reflected == ("sort",)
    assert GH_TOKEN not in json.dumps(user.to_dict())
    # unencoded item with no response: status from <status>
    assert other.status == 404 and other.response_length == 0


def test_burp_rejects_entities_and_bad_xml():
    with pytest.raises(TrafficImportError, match="entities"):
        parse_burp('<!DOCTYPE x [<!ENTITY a "b">]><items/>')
    with pytest.raises(TrafficImportError, match="invalid Burp XML"):
        parse_burp("<items><item>")


def test_burp_skips_items_without_url_or_request():
    doc = burp_doc("<item><url>https://a.acme.com/</url></item>", "<item><request/></item>")
    assert parse_burp(doc) == []


def test_burp_method_falls_back_to_request_line():
    item = burp_item("https://a.acme.com/x", "DELETE /x HTTP/1.1\r\nHost: a\r\n\r\n", method="")
    assert parse_burp(burp_doc(item))[0].method == "DELETE"


def test_bad_base64_is_reported(monkeypatch):
    def boom(*_a, **_k):
        raise ValueError("nope")

    monkeypatch.setattr(importers.base64, "b64decode", boom)
    with pytest.raises(TrafficImportError, match="base64"):
        parse_burp(burp_doc(burp_item("https://a.acme.com/", "GET / HTTP/1.1\r\n\r\n")))


def test_har_sample_parses():
    search, update = parse_har(sample_har())
    assert search.status == 200
    assert search.reflected == ("q",)
    assert search.mime == "text/html"
    assert search.response_length == 30
    assert ("Content-Type", "application/json") in update.request_headers
    params = {p.name: p.value for p in update.params}
    assert params["user.api_key"] == MASK
    assert "k-123456" not in update.request_body


def test_har_handles_odd_entries():
    doc = har_doc(
        {"request": "nope"},
        {"request": {"method": "GET"}},
        har_entry("https://a.acme.com/", status=0, headers=[{"value": "no-name"}, "junk"]),
    )
    doc_obj = json.loads(doc)
    doc_obj["log"]["entries"][2]["response"]["content"] = {"size": -1}
    doc_obj["log"]["entries"][2]["request"]["headers"] = "not-a-list"
    (only,) = parse_har(json.dumps(doc_obj))
    assert only.status is None
    assert only.response_length == 0


def test_har_errors():
    with pytest.raises(TrafficImportError, match="invalid HAR"):
        parse_har("{nope")
    with pytest.raises(TrafficImportError, match="log.entries"):
        parse_har(json.dumps({"log": {}}))
    with pytest.raises(TrafficImportError, match="log.entries"):
        parse_har("[]")


def test_detect_and_dispatch():
    assert detect_format("  <?xml") == "burp"
    assert detect_format('{"log":') == "har"
    with pytest.raises(TrafficImportError, match="unrecognized"):
        detect_format("hello")
    assert len(parse_export(sample_har())) == 2
    assert len(parse_export(sample_burp(), "burp")) == 4
    assert len(parse_export(sample_har(), "har")) == 2
    with pytest.raises(TrafficImportError, match="unknown format"):
        parse_export("{}", "pcap")


def test_read_export_size_limit(tmp_path, monkeypatch):
    f = tmp_path / "x.har"
    f.write_text("{}")
    assert read_export(f) == "{}"
    monkeypatch.setattr(importers, "MAX_FILE", 1)
    with pytest.raises(TrafficImportError, match="limit"):
        read_export(f)


def test_exchange_roundtrip():
    ex = parse_har(sample_har())[1]
    again = Exchange.from_dict(json.loads(json.dumps(ex.to_dict())))
    assert again == ex
    assert again.id == ex.id
    assert ex.origin == "https://shop.acme.com"


def test_origin_keeps_non_default_port():
    ex = parse_har(har_doc(har_entry("http://a.acme.com:8080/x")))[0]
    assert ex.origin == "http://a.acme.com:8080"


def test_url_credentials_and_bad_ports():
    raw = "GET /p HTTP/1.1\r\nHost: a.acme.com\r\n\r\n"
    ex = importers.exchange_from_raw("x", "https://admin:s3cretPass@a.acme.com:8443/p", raw)
    assert ex.url == "https://a.acme.com:8443/p" and ex.port == 8443
    assert "s3cret" not in json.dumps(ex.to_dict()) and ex.redactions >= 1
    with pytest.raises(TrafficImportError, match="bad port"):
        importers.exchange_from_raw("x", "http://a.acme.com:99999/p", raw)

    doc = burp_doc(
        burp_item("http://a.acme.com:99999/x", "GET /x HTTP/1.1\r\n\r\n"),
        burp_item("https://a.acme.com/ok", "GET /ok HTTP/1.1\r\n\r\n"),
    )
    assert [e.path for e in parse_burp(doc)] == ["/ok"]
    har = har_doc(har_entry("http://a.acme.com:abc/"), har_entry("https://a.acme.com/fine"))
    assert [e.path for e in parse_har(har)] == ["/fine"]


def test_har_fields_of_the_wrong_type_are_ignored():
    doc_obj = json.loads(har_doc(har_entry("https://a.acme.com/x", status=200)))
    entry = doc_obj["log"]["entries"][0]
    entry["request"]["postData"] = "a=1"
    entry["response"] = ["not", "an", "object"]
    (only,) = parse_har(json.dumps(doc_obj))
    assert only.status is None and only.request_body == ""
