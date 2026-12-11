"""run_verify goes through the workspace gateway and leaves an audit trail."""

from __future__ import annotations

from huntkit.core.config import Config
from huntkit.core.workspace import Workspace
from huntkit.verify.client import Probe
from huntkit.verify.run import run_verify


def test_run_verify_audits_each_host(tmp_path):
    ws = Workspace.open("acme", base=tmp_path)
    ws.set_scope(["in.example.com"], [])
    ws.append_unique("recon/live.txt", ["http://in.example.com", "http://out.example.com"])
    ws.append_unique(
        "urls/urls.txt", ["http://in.example.com/.git/HEAD", "http://out.example.com/.git/HEAD"]
    )
    probed: list[str] = []

    def fake(url, **kwargs):
        probed.append(url)
        if url.endswith("/.git/HEAD"):
            return Probe(url, 200, "ref: refs/heads/main", "text/plain", 20)
        return Probe(url, 404, "nope", "text/plain", 4)

    assert run_verify(ws, Config(), probe_fn=fake) == 1
    assert all("out.example.com" not in u for u in probed)

    entries = ws.gateway().audit.entries()  # type: ignore[union-attr]
    decisions = {e["target"]: e["allowed"] for e in entries if e["kind"] == "decision"}
    assert decisions == {"in.example.com": True, "out.example.com": False}
    (outcome,) = [e for e in entries if e["kind"] == "outcome"]
    assert outcome["outcome"] == "confirmed" and outcome["evidence_id"] == "git-exposed"
