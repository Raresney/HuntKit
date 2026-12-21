"""The God Mode release build: version guard, archive audit, staging."""

from __future__ import annotations

import importlib.util
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "godmode" / "build_release.py"


@pytest.fixture(scope="module")
def rel():
    spec = importlib.util.spec_from_file_location("build_release", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _zip(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return path


def test_version_guard(rel):
    rel.check_version("0.1.0", dev=False)
    rel.check_version("0.1.0-dev", dev=True)
    with pytest.raises(rel.ReleaseError, match="development version"):
        rel.check_version("0.1.0-dev", dev=False)
    with pytest.raises(rel.ReleaseError, match="unexpected"):
        rel.check_version("one", dev=True)
    assert rel.godmode_version()


def test_tree_guard(rel):
    def runner(dirty):
        def run(argv, cwd):
            return "abc1234\n" if "rev-parse" in argv else dirty

        return run

    assert rel.check_tree(runner(""), dev=False) == "abc1234"
    assert rel.check_tree(runner(" M x.py"), dev=True) == "abc1234-dirty"
    with pytest.raises(rel.ReleaseError, match="uncommitted"):
        rel.check_tree(runner(" M x.py"), dev=False)


def test_audit_flags_missing_and_forbidden_files(rel, tmp_path):
    good = dict.fromkeys(rel.REQUIRED_IN_WHEEL, b"x")
    good["huntkit/secrets/patterns.py"] = b"r'(-----BEGIN (?:RSA )?PRIVATE KEY-----)'"
    assert rel.audit_archive(_zip(tmp_path / "ok.whl", good), rel.REQUIRED_IN_WHEEL) == []

    pem = b"-----BEGIN PRIVATE KEY-----\n" + b"A" * 64 + b"\n-----END PRIVATE KEY-----\n"
    bad = dict(good)
    del bad["huntkit/godmode/LICENSE"]
    bad["huntkit/godmode/keys_backup.py"] = pem
    bad["godmode-k1.pem"] = b"x"
    bad["scripts/godmode/issue_license.py"] = b"x"
    bad["tests/godmode/test_x.py"] = b"x"
    bad["acme/audit.jsonl"] = b"x"
    bad[".claude/settings.json"] = b"x"
    problems = rel.audit_archive(_zip(tmp_path / "bad.whl", bad), rel.REQUIRED_IN_WHEEL)
    assert "missing huntkit/godmode/LICENSE" in problems
    assert "private key material in huntkit/godmode/keys_backup.py" in problems
    forbidden = {p.split()[-1] for p in problems if p.startswith("forbidden")}
    assert forbidden == {
        "godmode-k1.pem",
        "scripts/godmode/issue_license.py",
        "tests/godmode/test_x.py",
        "acme/audit.jsonl",
        ".claude/settings.json",
    }


def test_stage_writes_checksums_and_zip(rel, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.whl").write_bytes(b"wheel")
    (src / "INSTALL.md").write_text("guide")
    dest = tmp_path / "out" / "huntkit-godmode-0.1.0-dev"
    dest.mkdir(parents=True)
    (dest / "stale.txt").write_text("old")
    folder = rel.stage(dest, {"a.whl": src / "a.whl", "INSTALL.md": src / "INSTALL.md"})
    assert sorted(p.name for p in folder.iterdir()) == ["INSTALL.md", "SHA256SUMS", "a.whl"]
    # sha256sum -c reads a CR as part of the file name, so Windows builds need LF too.
    assert b"\r" not in (folder / "SHA256SUMS").read_bytes()
    sums = (folder / "SHA256SUMS").read_text().splitlines()
    assert sums[1] == f"{rel.sha256(folder / 'a.whl')}  a.whl"

    archive = rel.zip_folder(folder)
    assert archive.name == "huntkit-godmode-0.1.0-dev.zip"
    with zipfile.ZipFile(archive) as zf:
        assert "huntkit-godmode-0.1.0-dev/SHA256SUMS" in zf.namelist()


def test_main_reports_failures(rel, capsys, monkeypatch):
    monkeypatch.setattr(rel, "godmode_version", lambda: "0.1.0-dev")
    assert rel.main([], runner=lambda argv, cwd: "") == 1
    assert "development version" in capsys.readouterr().err


def test_build_refuses_a_wheel_that_fails_the_audit(rel, tmp_path, monkeypatch):
    def runner(argv, cwd):
        if "wheel" in argv:
            out = Path(argv[argv.index("-w") + 1])
            out.mkdir(parents=True, exist_ok=True)
            _zip(out / "huntkit-0.4.0-py3-none-any.whl", {"huntkit/__init__.py": b""})
        return "abc1234\n" if "rev-parse" in argv else ""

    monkeypatch.setattr(rel, "godmode_version", lambda: "0.1.0")
    with pytest.raises(rel.ReleaseError, match="missing huntkit/godmode/LICENSE"):
        rel.build(dev=False, burp=False, out_root=tmp_path, runner=runner)


def test_build_stages_an_audited_bundle(rel, tmp_path, monkeypatch):
    def runner(argv, cwd):
        if "wheel" in argv:
            out = Path(argv[argv.index("-w") + 1])
            out.mkdir(parents=True, exist_ok=True)
            files = dict.fromkeys(rel.REQUIRED_IN_WHEEL, b"x")
            _zip(out / "huntkit-0.4.0-py3-none-any.whl", files)
        return "abc1234\n" if "rev-parse" in argv else ""

    monkeypatch.setattr(rel, "godmode_version", lambda: "0.1.0")
    assert rel.main(["--no-burp", "--out", str(tmp_path)], runner=runner) == 0
    folder = tmp_path / "huntkit-godmode-0.1.0"
    names = sorted(p.name for p in folder.iterdir())
    assert names == [
        "INSTALL.md",
        "LICENSE-GODMODE.txt",
        "LICENSE-MIT.txt",
        "SHA256SUMS",
        "huntkit-0.4.0-py3-none-any.whl",
    ]
    assert (tmp_path / "huntkit-godmode-0.1.0.zip").is_file()
