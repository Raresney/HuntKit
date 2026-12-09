"""Small Burp and HAR exports shared by the traffic tests."""

from __future__ import annotations

import base64
import json

GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def burp_item(
    url: str,
    raw_request: str,
    raw_response: str = "",
    *,
    method: str = "GET",
    encode: bool = True,
    status: str = "",
    mimetype: str = "HTML",
) -> str:
    req = _b64(raw_request) if encode else raw_request
    resp = _b64(raw_response) if encode else raw_response
    flag = "true" if encode else "false"
    response = f'<response base64="{flag}"><![CDATA[{resp}]]></response>' if raw_response else ""
    return (
        "<item>"
        f"<url><![CDATA[{url}]]></url>"
        f"<method><![CDATA[{method}]]></method>"
        f'<request base64="{flag}"><![CDATA[{req}]]></request>'
        f"<status>{status}</status>"
        f"<responselength>{len(raw_response)}</responselength>"
        f"<mimetype>{mimetype}</mimetype>"
        f"{response}"
        "</item>"
    )


def burp_doc(*items: str) -> str:
    return (
        '<?xml version="1.0"?>\n'
        "<!DOCTYPE items [\n<!ELEMENT items (item*)>\n]>\n"
        '<items burpVersion="2024.1">' + "".join(items) + "</items>"
    )


def sample_burp() -> str:
    login = (
        "POST /api/login?next=/home HTTP/1.1\r\n"
        "Host: app.acme.com\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Cookie: sid=abc123; theme=dark\r\n"
        "\r\n"
        "username=alice&password=hunter2"
    )
    login_resp = "HTTP/1.1 302 Found\r\nSet-Cookie: sid=zzz999; Path=/; Secure\r\n\r\n"
    user = (
        "GET /api/users/1042/orders?sort=date HTTP/1.1\r\n"
        "Host: app.acme.com\r\n"
        f"Authorization: Bearer {GH_TOKEN}\r\n"
        "\r\n"
    )
    user_resp = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"sorted":"date"}'
    other = "GET /api/users/77/orders HTTP/1.1\r\nHost: app.acme.com\r\n\r\n"
    evil = "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"
    return burp_doc(
        burp_item("https://app.acme.com/api/login?next=/home", login, login_resp, method="POST"),
        burp_item("https://app.acme.com/api/users/1042/orders?sort=date", user, user_resp),
        burp_item("https://app.acme.com/api/users/77/orders", other, encode=False, status="404"),
        burp_item("https://evil.example/", evil),
    )


def har_entry(
    url: str,
    *,
    method: str = "GET",
    headers: list[dict] | None = None,
    post: dict | None = None,
    status: int = 200,
    content: dict | None = None,
) -> dict:
    request: dict = {"method": method, "url": url, "headers": headers or []}
    if post is not None:
        request["postData"] = post
    return {
        "request": request,
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
            "content": content or {"size": 0, "mimeType": "text/html", "text": ""},
        },
    }


def har_doc(*entries: dict) -> str:
    return json.dumps({"log": {"version": "1.2", "entries": list(entries)}})


def sample_har() -> str:
    search = har_entry(
        "https://shop.acme.com/search?q=shoes&redirect=https://acme.com/x",
        content={
            "size": 30,
            "mimeType": "text/html",
            "text": _b64("<p>results for shoes</p>"),
            "encoding": "base64",
        },
    )
    update = har_entry(
        "https://shop.acme.com/api/profile",
        method="PUT",
        post={
            "mimeType": "application/json",
            "text": json.dumps(
                {"user": {"id": 5, "api_key": "k-123456"}, "tags": ["a"], "avatar": None}
            ),
        },
    )
    return har_doc(search, update)
