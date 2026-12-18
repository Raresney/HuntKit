import pytest

from huntkit.utils.urls import strip_cache_buster


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://a.com/docs/app.js?v=1596328976710", "http://a.com/docs/app.js"),
        ("http://a.com/s.CSS?ver=2&_=9", "http://a.com/s.CSS"),
        ("http://a.com/app.js?v=", "http://a.com/app.js"),
    ],
)
def test_version_query_dropped_from_static_assets(url, expected):
    assert strip_cache_buster(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://a.com/app.js",
        "http://a.com/app.js?callback=x",
        "http://a.com/app.js?v=1&file=x",
        "http://a.com/item.php?v=1",
        "http://a.com/api/users.json?version=2",
        "http://a.com/?v=1",
        "http://[bad/app.js?v=1",
    ],
)
def test_other_urls_unchanged(url):
    assert strip_cache_buster(url) == url
