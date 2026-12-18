"""URL clean-up for gathered result sets."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit, urlunsplit

# Only front-end assets. Data and document formats (.json, .xml, .pdf, pages)
# stay out: there a parameter can select different content.
_STATIC_EXTENSIONS = (
    ".js",
    ".mjs",
    ".css",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
)
_CACHE_BUSTERS = frozenset({"v", "ver", "version", "rev", "cb", "ts", "_"})


def strip_cache_buster(url: str) -> str:
    """Drop the query from a static asset when it holds only version params.

    ``/app.js?v=1`` and ``/app.js?v=2`` are the same file to a scanner. Any
    other URL is returned unchanged.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.query or not parts.path.lower().endswith(_STATIC_EXTENSIONS):
        return url
    params = parse_qsl(parts.query, keep_blank_values=True)
    if not params or any(name.lower() not in _CACHE_BUSTERS for name, _ in params):
        return url
    return urlunsplit(parts._replace(query=""))
