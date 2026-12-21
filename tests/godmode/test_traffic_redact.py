import json

from huntkit.godmode.traffic.parse import build_exchange, header, split_raw, status_from_line
from huntkit.godmode.traffic.redact import (
    MASK,
    Counter,
    is_sensitive_name,
    redact_cookie_value,
    redact_header,
    redact_set_cookie,
    redact_value,
    scrub_body,
    scrub_text,
)

from .traffic_fixtures import GH_TOKEN

AWS = "AKIA" + "ABCDEFGHIJKLMNOP"


def test_sensitive_names():
    for name in ("password", "user_pwd", "csrf_token", "API-Key", "sessid", "jwt", "authcode"):
        assert is_sensitive_name(name), name
    for name in ("author", "username", "page", "id"):
        assert not is_sensitive_name(name), name


def test_scrub_text_masks_catalog_matches_and_counts():
    counter = Counter()
    out = scrub_text(f"key={AWS} tok={GH_TOKEN}", counter)
    assert AWS not in out and GH_TOKEN not in out
    assert out.count(MASK) == 2
    assert counter.count == 2
    assert scrub_text("") == ""
    assert scrub_text("nothing here") == "nothing here"


def test_scrub_text_keeps_low_entropy_generic_matches():
    text = 'aws_secret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"'
    assert scrub_text(text) == text


def test_scrub_text_masks_emails():
    counter = Counter()
    out = scrub_text("to rares123@gmail.com and admin@sub.example.co.uk now", counter)
    assert "rares123@gmail.com" not in out
    assert "admin@sub.example.co.uk" not in out
    assert out.count(MASK) == 2
    assert counter.count == 2
    assert scrub_text("no at sign here") == "no at sign here"


def test_email_header_and_value_masked():
    # An app header and a login parameter both carry the address in the clear.
    assert redact_header("X-User-Email", "rares123@gmail.com") == MASK
    assert redact_value("email", "rares123@gmail.com") == MASK


def test_scrub_body_keeps_emails_as_evidence():
    # A leaked address in a kept response body is the proof an IDOR turns on.
    body = '{"email":"victim@acme.com","token":"secret-value-here"}'
    out = scrub_body(body)
    assert "victim@acme.com" in out
    assert "secret-value-here" not in out


def test_cookie_and_set_cookie():
    counter = Counter()
    assert redact_cookie_value("a=1; b=2; flag", counter) == f"a={MASK}; b={MASK}; flag"
    assert counter.count == 2
    assert redact_set_cookie("sid=x; Path=/; Secure") == f"sid={MASK}; Path=/; Secure"
    assert redact_set_cookie("garbage") == "garbage"


def test_redact_header_variants():
    assert redact_header("Authorization", "Bearer abc") == f"Bearer {MASK}"
    assert redact_header("Authorization", "opaque") == MASK
    assert redact_header("X-Api-Key", "k") == MASK
    assert redact_header("Cookie", "a=1") == f"a={MASK}"
    assert redact_header("Set-Cookie", "a=1; Path=/") == f"a={MASK}; Path=/"
    assert redact_header("X-Debug", f"t {GH_TOKEN}") == f"t {MASK}"
    assert redact_header("Accept", "text/html") == "text/html"


def test_redact_value():
    assert redact_value("password", "hunter2") == MASK
    assert redact_value("password", "") == ""
    assert redact_value("q", "shoes") == "shoes"


def test_split_raw_and_status():
    line, headers, body = split_raw("HTTP/1.1 200 OK\r\nA: 1\r\nbad line\r\n\r\nbody")
    assert line == "HTTP/1.1 200 OK"
    assert headers == [("A", "1")]
    assert body == "body"
    assert header(headers, "a") == "1"
    assert header(headers, "missing") == ""
    assert status_from_line(line) == 200
    assert status_from_line("garbage") is None


def _exchange(**kw):
    base = {
        "source": "burp",
        "method": "get",
        "url": "https://App.acme.com/x",
        "request_headers": [],
        "request_body": "",
        "status": 200,
        "response_headers": [],
        "response_body": "",
    }
    base.update(kw)
    return build_exchange(**base)


def test_nothing_sensitive_survives_in_the_stored_record():
    ex = _exchange(
        method="post",
        url=f"https://app.acme.com/reset/{GH_TOKEN}?token=s3cret&q=1#frag",
        request_headers=[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", "sid=abc123"),
            ("Authorization", "Bearer zzz"),
        ],
        request_body="user=alice&password=hunter2",
        response_headers=[("Set-Cookie", "sid=new999; Path=/")],
    )
    dumped = json.dumps(ex.to_dict())
    for secret in ("hunter2", "s3cret", "abc123", "zzz", "new999", GH_TOKEN, "frag"):
        assert secret not in dumped, secret
    assert ex.method == "POST"
    assert ex.host == "app.acme.com"
    assert ex.redactions >= 6
    names = {(p.name, p.location) for p in ex.params}
    assert {("token", "query"), ("q", "query"), ("sid", "cookie"), ("password", "form")} <= names


def test_json_body_is_flattened_and_redacted():
    body = json.dumps({"user": {"id": 5, "api_key": "k"}, "tags": ["a", "b"], "n": None, "pin": 7})
    ex = _exchange(request_headers=[("Content-Type", "application/json")], request_body=body)
    params = {p.name: p.value for p in ex.params}
    assert params["user.id"] == "5"
    assert params["user.api_key"] == MASK
    assert params["tags[]"] in ("a", "b")
    assert params["n"] == ""
    assert '"k"' not in ex.request_body


def test_json_numbers_under_sensitive_keys_are_masked():
    ex = _exchange(
        request_headers=[("Content-Type", "application/json")],
        request_body=json.dumps({"otp": 123456}),
    )
    assert "123456" not in ex.request_body


def test_broken_json_body_falls_back_to_scrubbing():
    ex = _exchange(
        request_headers=[("Content-Type", "application/json")],
        request_body="{broken " + AWS,
    )
    assert AWS not in ex.request_body
    assert ex.params == ()


def test_multipart_body():
    body = (
        "--b\r\n"
        'Content-Disposition: form-data; name="title"\r\n\r\nhello\r\n'
        "--b\r\n"
        'Content-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n'
        "--b\r\n"
        'Content-Disposition: form-data; name="doc"; filename="a.txt"\r\n'
        "Content-Type: text/plain\r\n\r\nfile-bytes\r\n"
        "--b--\r\n"
    )
    ex = _exchange(
        request_headers=[("Content-Type", "multipart/form-data; boundary=b")],
        request_body=body,
    )
    params = {p.name: p.value for p in ex.params}
    assert params == {"title": "hello", "password": MASK, "doc": "(file)"}
    assert "hunter2" not in ex.request_body


def test_reflection_and_mime_detection():
    ex = _exchange(
        url="https://app.acme.com/s?q=shoes&x=ab&password=hunter2",
        response_headers=[("Content-Type", "text/html; charset=utf-8")],
        response_body="you searched shoes ab hunter2",
    )
    assert ex.reflected == ("q",)
    assert ex.mime == "text/html"
    assert ex.response_length == len("you searched shoes ab hunter2")


def test_host_header_fallback_and_default_port():
    ex = _exchange(url="/relative", request_headers=[("Host", "api.acme.com:8080")])
    assert ex.host == "api.acme.com"
    assert ex.port == 80
    assert ex.origin == "http://api.acme.com"


def test_body_is_capped():
    ex = _exchange(request_body="x" * 70_000)
    assert len(ex.request_body) == 64 * 1024
