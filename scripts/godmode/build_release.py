"""Build the God Mode bundle a buyer downloads.

This script is not part of the package and never ships in a build. Run it from
the root of the private repository:

    python scripts/godmode/build_release.py            # a release, clean tree only
    python scripts/godmode/build_release.py --dev      # allow a -dev version and local edits

It writes ``dist/godmode/huntkit-godmode-<version>/`` and a zip of that folder:

    huntkit-<core>-py3-none-any.whl   the package, Standard core plus huntkit/godmode
    huntkit-burp-<version>.jar        the Burp extension
    INSTALL.md                        buyer install guide
    LICENSE-GODMODE.txt               the proprietary terms for God Mode
    LICENSE-MIT.txt                   the MIT terms for the Standard core
    SHA256SUMS                        checksums of every file above

Before anything is copied, the wheel and the jar are audited: they must hold
the files a buyer needs and nothing from the issuing side (private keys,
license files, the issuing scripts, tests, workspace data).
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess  # nosec B404 - runs pip, git, javac and jar with fixed argv
import sys
import tempfile
import zipfile
from collections.abc import Callable, Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BURP = ROOT / "extensions" / "burp"
MONTOYA = BURP / "montoya-api-2023.12.1.jar"

# Paths every wheel must contain.
REQUIRED_IN_WHEEL = (
    "huntkit/__init__.py",
    "huntkit/godmode/__init__.py",
    "huntkit/godmode/LICENSE",
    "huntkit/godmode/licensing/keys.py",
    "huntkit/godmode/dashboard/static/index.html",
    "huntkit/godmode/dashboard/static/app.js",
)

# A path matching any of these must never ship.
FORBIDDEN_NAMES = re.compile(
    r"(\.pem$|\.key$|\.license$|issue_license|build_release|(^|/)tests?/|(^|/)scripts/"
    r"|(^|/)\.claude/|audit\.jsonl$|(^|/)workspaces/|\.huntkit-signing|\.env$)",
    re.IGNORECASE,
)

# File content that must never ship: a PEM private key block with its body.
# The secret scanner's own detection pattern does not match, because it has no body.
PRIVATE_PEM = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{40}")

Runner = Callable[[list[str], Path], str]


class ReleaseError(RuntimeError):
    pass


def run(argv: list[str], cwd: Path) -> str:
    done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False)  # nosec B603
    if done.returncode != 0:
        raise ReleaseError(f"{' '.join(argv[:3])} failed:\n{done.stderr.strip() or done.stdout}")
    return done.stdout


def godmode_version() -> str:
    text = (ROOT / "huntkit" / "godmode" / "edition.py").read_text(encoding="utf-8")
    m = re.search(r'^GODMODE_VERSION = "([^"]+)"', text, re.MULTILINE)
    if m is None:
        raise ReleaseError("GODMODE_VERSION not found in huntkit/godmode/edition.py")
    return m.group(1)


def check_version(version: str, *, dev: bool) -> None:
    if not re.fullmatch(r"\d+\.\d+\.\d+(-dev)?", version):
        raise ReleaseError(f"unexpected God Mode version {version!r}")
    if version.endswith("-dev") and not dev:
        raise ReleaseError(
            f"{version} is a development version; set a release version or pass --dev"
        )


def check_tree(runner: Runner, *, dev: bool) -> str:
    """Return the commit being built. A release needs a clean tree."""
    commit = runner(["git", "rev-parse", "--short", "HEAD"], ROOT).strip()
    dirty = runner(["git", "status", "--porcelain", "--untracked-files=no"], ROOT).strip()
    if dirty and not dev:
        raise ReleaseError("working tree has uncommitted changes; commit them or pass --dev")
    return commit + ("-dirty" if dirty else "")


def audit_archive(path: Path, required: Iterable[str] = ()) -> list[str]:
    """Problems with a wheel or jar: missing required paths, forbidden names or content."""
    problems = []
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        present = set(names)
        problems += [f"missing {need}" for need in required if need not in present]
        for name in names:
            if FORBIDDEN_NAMES.search(name):
                problems.append(f"forbidden file {name}")
                continue
            data = zf.read(name)
            if PRIVATE_PEM.search(data):
                problems.append(f"private key material in {name}")
    return problems


def build_wheel(runner: Runner, out: Path) -> Path:
    runner(
        [sys.executable, "-m", "pip", "wheel", str(ROOT), "--no-deps", "-q", "-w", str(out)], ROOT
    )
    wheels = sorted(out.glob("huntkit-*.whl"))
    if len(wheels) != 1:
        raise ReleaseError(f"expected one wheel, found {[w.name for w in wheels]}")
    return wheels[0]


def build_jar(runner: Runner, out: Path, version: str) -> Path:
    if shutil.which("javac") is None or shutil.which("jar") is None:
        raise ReleaseError(
            "javac and jar (JDK 17+) are needed for the Burp extension; or pass --no-burp"
        )
    classes = out / "classes"
    sources = sorted(str(p) for p in (BURP / "src" / "main" / "java").rglob("*.java"))
    runner(["javac", "--release", "17", "-cp", str(MONTOYA), "-d", str(classes), *sources], BURP)
    resources = BURP / "src" / "main" / "resources"
    if resources.is_dir():
        shutil.copytree(resources, classes, dirs_exist_ok=True)
    jar = out / f"huntkit-burp-{version}.jar"
    runner(["jar", "cf", str(jar), "-C", str(classes), "."], BURP)
    return jar


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stage(dest: Path, files: dict[str, Path]) -> Path:
    """Copy ``files`` (name in the bundle -> source) into ``dest`` and write SHA256SUMS."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    lines = []
    for name, source in sorted(files.items()):
        target = dest / name
        shutil.copyfile(source, target)
        lines.append(f"{sha256(target)}  {name}")
    (dest / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return dest


def zip_folder(folder: Path) -> Path:
    archive = folder.parent / f"{folder.name}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.iterdir()):
            zf.write(path, f"{folder.name}/{path.name}")
    return archive


def build(*, dev: bool, burp: bool, out_root: Path, runner: Runner = run) -> tuple[Path, Path, str]:
    version = godmode_version()
    check_version(version, dev=dev)
    commit = check_tree(runner, dev=dev)
    with tempfile.TemporaryDirectory(prefix="hk-release-") as tmp_name:
        tmp = Path(tmp_name)
        wheel = build_wheel(runner, tmp / "wheel")
        problems = audit_archive(wheel, REQUIRED_IN_WHEEL)
        files = {
            wheel.name: wheel,
            "INSTALL.md": ROOT / "docs" / "godmode" / "INSTALL.md",
            "LICENSE-GODMODE.txt": ROOT / "huntkit" / "godmode" / "LICENSE",
            "LICENSE-MIT.txt": ROOT / "LICENSE",
        }
        if burp:
            jar = build_jar(runner, tmp / "burp", version)
            problems += [f"{jar.name}: {p}" for p in audit_archive(jar)]
            files[jar.name] = jar
        if problems:
            raise ReleaseError("audit failed:\n  " + "\n  ".join(problems))
        folder = stage(out_root / f"huntkit-godmode-{version}", files)
    return folder, zip_folder(folder), commit


def main(argv: list[str] | None = None, runner: Runner = run) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dev", action="store_true", help="allow a -dev version and local edits")
    parser.add_argument("--no-burp", action="store_true", help="skip the Burp extension jar")
    parser.add_argument("--out", type=Path, default=ROOT / "dist" / "godmode")
    args = parser.parse_args(argv)
    try:
        folder, archive, commit = build(
            dev=args.dev, burp=not args.no_burp, out_root=args.out, runner=runner
        )
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"built from {commit}")
    print((folder / "SHA256SUMS").read_text(encoding="utf-8").rstrip())
    print(f"bundle: {archive}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
