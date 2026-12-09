"""G1 HTTP intelligence: offline analysis of traffic exported from a proxy.

Import Burp "Save items" XML or HAR, redact it, template the endpoints, and
flag parameters worth testing. Nothing here sends a request.
"""

from __future__ import annotations

from .importers import TrafficImportError, parse_burp, parse_export, parse_har
from .intel import PARAM_RULES, Endpoint, ParamFinding, build_endpoints, param_findings
from .model import Exchange, Param
from .store import ImportResult, import_exchanges, load_endpoints, load_exchanges
from .templating import SEGMENT_RULES, template_path

__all__ = [
    "PARAM_RULES",
    "SEGMENT_RULES",
    "Endpoint",
    "Exchange",
    "ImportResult",
    "Param",
    "ParamFinding",
    "TrafficImportError",
    "build_endpoints",
    "import_exchanges",
    "load_endpoints",
    "load_exchanges",
    "param_findings",
    "parse_burp",
    "parse_export",
    "parse_har",
    "template_path",
]
