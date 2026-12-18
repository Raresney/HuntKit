from huntkit.core.config import Config
from huntkit.core.runner import CommandRunner
from huntkit.core.workspace import Workspace
from huntkit.pipeline import Pipeline, run_recon
from huntkit.plugins import (
    Capability,
    Category,
    InputMode,
    PluginContext,
    PluginResult,
    ToolPlugin,
)
from huntkit.plugins.registry import PluginRegistry


# --- stub plugins named to match the pipeline's stage map ------------------
class StubSubfinder(ToolPlugin):
    name = "subfinder"
    category = Category.DISCOVERY
    consumes = Capability.DOMAIN
    produces = Capability.SUBDOMAIN
    input_mode = InputMode.TARGET
    ITEMS = ["api.example.com", "www.example.com", "leak.notscope.org"]

    def build_args(self, ctx: PluginContext):
        return []

    def execute(self, ctx: PluginContext) -> PluginResult:
        return PluginResult(self.name, self.produces, items=list(self.ITEMS), ok=True)


class StubHttpx(ToolPlugin):
    name = "httpx"
    category = Category.RESOLVE
    consumes = Capability.SUBDOMAIN
    produces = Capability.URL
    input_mode = InputMode.STDIN

    def build_args(self, ctx: PluginContext):
        return []

    def execute(self, ctx: PluginContext) -> PluginResult:
        # echo each input host back as a live https url
        return PluginResult(
            self.name,
            self.produces,
            items=[f"https://{h}" for h in ctx.inputs],
            ok=True,
        )


class StubDnsx(ToolPlugin):
    name = "dnsx"
    category = Category.RESOLVE
    consumes = Capability.SUBDOMAIN
    produces = Capability.HOST
    input_mode = InputMode.STDIN

    def build_args(self, ctx: PluginContext):
        return []

    def execute(self, ctx: PluginContext) -> PluginResult:
        # pretend www.* does not resolve — drop it from the live set
        resolved = [h for h in ctx.inputs if not h.startswith("www.")]
        return PluginResult(self.name, self.produces, items=resolved, ok=True)


class CountingSub(ToolPlugin):
    name = "subfinder"
    category = Category.DISCOVERY
    consumes = Capability.DOMAIN
    produces = Capability.SUBDOMAIN
    input_mode = InputMode.TARGET
    calls = 0

    def build_args(self, ctx: PluginContext):
        return []

    def execute(self, ctx: PluginContext) -> PluginResult:
        type(self).calls += 1
        return PluginResult(self.name, self.produces, items=["api.example.com"], ok=True)


class _RecordingGau(ToolPlugin):
    name = "gau"
    category = Category.DISCOVERY
    consumes = Capability.DOMAIN
    produces = Capability.URL
    input_mode = InputMode.TARGET
    calls = 0

    def build_args(self, ctx: PluginContext):
        return []

    def execute(self, ctx: PluginContext) -> PluginResult:
        type(self).calls += 1
        return PluginResult(self.name, self.produces, items=[], ok=True)


def _registry():
    reg = PluginRegistry()
    reg.register(StubSubfinder())
    reg.register(StubHttpx())
    return reg


def _ws(tmp_path):
    ws = Workspace.open("t", base=tmp_path)
    ws.set_scope(["*.example.com"], [])
    return ws


def test_full_chain_scope_and_dedupe(tmp_path):
    ws = _ws(tmp_path)
    cfg = Config()
    run_recon(
        ws,
        cfg,
        "example.com",
        runner=CommandRunner(cfg),
        registry=_registry(),
    )
    subs = ws.read_lines("recon/subdomains.txt")
    # seed + two in-scope subs; the out-of-scope host is filtered out
    assert subs == ["api.example.com", "example.com", "www.example.com"]
    assert "leak.notscope.org" not in subs
    # live stage consumed the subdomains and produced urls
    live = ws.read_lines("recon/live.txt")
    assert "https://example.com" in live and len(live) == 3


def test_counts_and_state_recorded(tmp_path):
    ws = _ws(tmp_path)
    cfg = Config()
    summary = run_recon(ws, cfg, "example.com", runner=CommandRunner(cfg), registry=_registry())
    assert ws.state.is_done("subs")
    assert ws.state.is_done("live")
    assert ws.state.counts["subdomains"] == 3
    assert ws.state.counts["live"] == 3
    # stages with no available tool are marked skipped, not failed
    assert ws.state.status("ports").value == "skipped"
    subs_stage = next(s for s in summary.stages if s.stage == "subs")
    assert subs_stage.new == 2  # seed added separately; 2 new in-scope subs
    assert subs_stage.ran == ["subfinder"]


def test_stage_selection_runs_only_requested(tmp_path):
    ws = _ws(tmp_path)
    cfg = Config()
    run_recon(
        ws, cfg, "example.com", stages=["subs"], runner=CommandRunner(cfg), registry=_registry()
    )
    assert ws.state.is_done("subs")
    # live not attempted
    assert ws.state.status("live").value == "pending"
    assert ws.read_lines("recon/live.txt") == []


def test_events_emitted(tmp_path):
    ws = _ws(tmp_path)
    cfg = Config()
    events = []
    Pipeline(
        ws,
        cfg,
        runner=CommandRunner(cfg),
        registry=_registry(),
        on_event=events.append,
    ).run("example.com", stages=["subs"])
    kinds = [e["event"] for e in events]
    assert "stage_start" in kinds
    assert "plugin_done" in kinds
    assert "stage_done" in kinds


def test_missing_tools_skip_gracefully(tmp_path):
    """An empty registry writes only the seed and marks stages skipped."""
    ws = _ws(tmp_path)
    cfg = Config()
    summary = run_recon(
        ws, cfg, "example.com", runner=CommandRunner(cfg), registry=PluginRegistry()
    )
    assert ws.read_lines("recon/subdomains.txt") == ["example.com"]  # seed only
    assert all(s.ran == [] for s in summary.stages)


def test_dnsx_resolve_narrows_live_set(tmp_path):
    """dnsx filters the subdomain list before live probing."""
    reg = PluginRegistry()
    reg.register(StubSubfinder())
    reg.register(StubDnsx())
    reg.register(StubHttpx())
    ws = _ws(tmp_path)
    cfg = Config()
    run_recon(ws, cfg, "example.com", runner=CommandRunner(cfg), registry=reg)
    resolved = ws.read_lines("recon/resolved.txt")
    assert "www.example.com" not in resolved  # dropped by dnsx
    assert "api.example.com" in resolved
    live = ws.read_lines("recon/live.txt")
    assert "https://www.example.com" not in live


def test_resume_skips_completed_stage(tmp_path):
    CountingSub.calls = 0
    reg = PluginRegistry()
    reg.register(CountingSub())
    ws = _ws(tmp_path)
    cfg = Config()
    run_recon(ws, cfg, "example.com", stages=["subs"], runner=CommandRunner(cfg), registry=reg)
    assert CountingSub.calls == 1
    # a second run resumes: the done stage is not executed again
    summary = run_recon(
        ws, cfg, "example.com", stages=["subs"], runner=CommandRunner(cfg), registry=reg
    )
    assert CountingSub.calls == 1
    assert summary.stages[0].resumed is True


def test_fresh_reruns_completed_stage(tmp_path):
    CountingSub.calls = 0
    reg = PluginRegistry()
    reg.register(CountingSub())
    ws = _ws(tmp_path)
    cfg = Config()
    run_recon(ws, cfg, "example.com", stages=["subs"], runner=CommandRunner(cfg), registry=reg)
    run_recon(
        ws,
        cfg,
        "example.com",
        stages=["subs"],
        resume=False,
        runner=CommandRunner(cfg),
        registry=reg,
    )
    assert CountingSub.calls == 2


def test_threads_option_runs(tmp_path):
    ws = _ws(tmp_path)
    cfg = Config()
    run_recon(ws, cfg, "example.com", threads=4, runner=CommandRunner(cfg), registry=_registry())
    assert ws.count("recon/subdomains.txt") == 3


def test_scope_filter_drops_out_of_scope_urls(tmp_path):
    ws = _ws(tmp_path)  # scope: *.example.com
    pipe = Pipeline(ws, Config())
    urls = [
        "https://api.example.com/login",
        "http://evil.org/x",  # out-of-scope host must be dropped
        "https://www.example.com:8443/app",  # port tolerated
    ]
    kept = pipe._scope_filter("urls", urls)
    assert kept == [
        "https://api.example.com/login",
        "https://www.example.com:8443/app",
    ]


def test_scope_filter_passes_other_stages_through(tmp_path):
    ws = _ws(tmp_path)
    pipe = Pipeline(ws, Config())
    items = ["1.2.3.4", "5.6.7.8"]
    # resolve/live/ports derive from the already-filtered subdomain set
    assert pipe._scope_filter("resolve", items) == items


def test_cidr_seed_skips_subdomain_phase(tmp_path):
    ws = Workspace.open("net", base=tmp_path)
    ws.set_scope(["10.0.0.0/24"], [])
    cfg = Config()
    run_recon(ws, cfg, "10.0.0.0/24", runner=CommandRunner(cfg), registry=_registry())
    # the CIDR seeds the resolved set directly, not the subdomain set
    assert ws.read_lines("recon/resolved.txt") == ["10.0.0.0/24"]
    assert ws.read_lines("recon/subdomains.txt") == []
    # subs stage never ran; live stage consumed the seed
    assert ws.state.status("subs").value != "done"
    assert ws.read_lines("recon/live.txt") == ["https://10.0.0.0/24"]


def test_ip_seed_skips_passive_url_plugins(tmp_path):
    ws = Workspace.open("host", base=tmp_path)
    ws.set_scope(["10.0.0.5"], [])
    cfg = Config()
    reg = _registry()
    reg.register(_RecordingGau())
    run_recon(ws, cfg, "10.0.0.5", runner=CommandRunner(cfg), registry=reg)
    # gau walks a seed domain; an IP seed must not invoke it
    assert _RecordingGau.calls == 0


def test_scope_filter_audits_dropped_hosts_only(tmp_path):
    ws = _ws(tmp_path)  # scope: *.example.com
    pipe = Pipeline(ws, Config())
    assert pipe._scope_filter("subs", ["a.example.com", "evil.org", "evil.org"]) == [
        "a.example.com"
    ]
    assert pipe._scope_filter("urls", ["http:///nohost"]) == []
    entries = ws.gateway().audit.entries()  # type: ignore[union-attr]
    assert [(e["action"], e["target"], e["allowed"]) for e in entries] == [
        ("recon.store", "evil.org", False)
    ]


def test_urls_stage_collapses_cache_busted_assets(tmp_path):
    ws = _ws(tmp_path)
    pipe = Pipeline(ws, Config())
    items = [
        "http://api.example.com/app.js?v=1",
        "http://api.example.com/app.js?v=2",
        "http://api.example.com/item?v=1",
        "http://api.example.com/item?v=2",
    ]
    result = PluginResult("gau", Capability.URL, items=items, ok=True)
    outcome = pipe._finalize_stage("urls", [("gau", result)])
    assert outcome.total == 3
    assert "http://api.example.com/app.js" in ws.read_lines("urls/urls.txt")
