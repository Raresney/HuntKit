import base64
import importlib.util
import json
from datetime import date
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from huntkit.app import app
from huntkit.godmode.doctor import CheckState, check_license
from huntkit.godmode.licensing import gate, state
from huntkit.godmode.licensing.state import LicenseState, Status, check_token, evaluate
from huntkit.godmode.licensing.token import (
    License,
    LicenseError,
    b64url_decode,
    b64url_encode,
    decode,
)
from huntkit.utils import terminal as term

from .conftest import TEST_KID

runner = CliRunner()
TODAY = date(2026, 6, 1)


def _lic(**kw):
    base = {
        "license_id": "hk-1",
        "licensee": "Acme",
        "kid": TEST_KID,
        "features": ("*",),
        "issued": date(2026, 1, 1),
        "expires": date(2026, 12, 31),
        "grace_days": 14,
    }
    base.update(kw)
    return License(**base)


# ---- token -----------------------------------------------------------------


def test_valid_token_roundtrips(signer):
    lic = decode(signer.token(), {TEST_KID: signer.public_b64})
    assert lic.licensee == "Acme Security"
    assert lic.features == ("*",)
    assert lic.expires == date(2027, 1, 1)
    assert lic.grants("anything")


def test_tampered_payload_is_rejected(signer):
    prefix, payload, sig = signer.token().split(".")
    data = json.loads(b64url_decode(payload))
    data["expires"] = "2099-01-01"
    forged = ".".join([prefix, b64url_encode(json.dumps(data).encode()), sig])
    with pytest.raises(LicenseError, match="altered or forged"):
        decode(forged, {TEST_KID: signer.public_b64})


def test_signature_from_another_key_is_rejected(signer):
    from .conftest import Signer

    other = Signer()
    with pytest.raises(LicenseError, match="altered or forged"):
        decode(other.token(), {TEST_KID: signer.public_b64})


@pytest.mark.parametrize(
    ("token", "match"),
    [
        ("nope", "not a HuntKit license"),
        ("HK2.a.b", "not a HuntKit license"),
        ("HK1.!!!.abc", "base64"),
        ("HK1." + b64url_encode(b"not json") + ".AA", "not JSON"),
        ("HK1." + b64url_encode(b"[]") + ".AA", "unknown key"),
        ("HK1." + b64url_encode(b'{"kid":"zz"}') + ".AA", "unknown key"),
    ],
)
def test_malformed_tokens(token, match):
    with pytest.raises(LicenseError, match=match):
        decode(token, {TEST_KID: base64.b64encode(b"\0" * 32).decode()})


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"product": "other"}, "not huntkit/godmode"),
        ({"edition": "standard"}, "not huntkit/godmode"),
        ({"features": "all"}, "list of ids"),
        ({"issued": "yesterday"}, "not a date"),
        ({"grace_days": -1}, "negative"),
        ({"grace_days": "x"}, "bad field"),
        ({"license_id": None, "licensee": None}, None),
    ],
)
def test_signed_but_wrong_payload(signer, overrides, match):
    token = signer.token(**overrides)
    if match is None:  # None values are stringified, still a valid license
        decode(token, {TEST_KID: signer.public_b64})
        return
    with pytest.raises(LicenseError, match=match):
        decode(token, {TEST_KID: signer.public_b64})


def test_missing_field_is_reported(signer):
    prefix_payload = signer.token()
    # build a signed payload without "licensee"
    from huntkit.godmode.licensing.token import assemble, signed_part

    payload = json.loads(b64url_decode(prefix_payload.split(".")[1]))
    del payload["licensee"]
    signed = signed_part(payload)
    token = assemble(signed, signer.key.sign(signed.encode()))
    with pytest.raises(LicenseError, match="missing field 'licensee'"):
        decode(token, {TEST_KID: signer.public_b64})


# ---- state -----------------------------------------------------------------


def test_evaluate_lifecycle():
    assert evaluate(_lic(), TODAY).status is Status.VALID
    assert evaluate(_lic(), TODAY).days_left == 213
    assert evaluate(_lic(expires=None), TODAY).status is Status.VALID
    grace = evaluate(_lic(expires=date(2026, 5, 25)), TODAY)
    assert (grace.status, grace.days_left, grace.active) == (Status.GRACE, 7, True)
    expired = evaluate(_lic(expires=date(2026, 5, 1)), TODAY)
    assert (expired.status, expired.active) == (Status.EXPIRED, False)
    future = evaluate(_lic(issued=date(2026, 6, 5)), TODAY)
    assert future.status is Status.INVALID and "clock" in future.reason
    assert evaluate(_lic(issued=date(2026, 6, 2)), TODAY).status is Status.VALID


def test_grants_and_summaries():
    some = evaluate(_lic(features=("http_intel",)), TODAY)
    assert some.grants("http_intel") and not some.grants("ai_agents")
    assert not evaluate(_lic(expires=date(2026, 1, 2)), TODAY).grants("http_intel")
    assert "213 day(s) left" in evaluate(_lic(), TODAY).summary()
    assert "never expires" in evaluate(_lic(expires=None), TODAY).summary()
    assert "grace ends in 7" in evaluate(_lic(expires=date(2026, 5, 25)), TODAY).summary()
    assert evaluate(_lic(expires=date(2026, 5, 1)), TODAY).summary().startswith("expired:")
    assert LicenseState(Status.MISSING).summary() == "none activated"
    assert LicenseState(Status.INVALID, reason="bad").summary() == "invalid: bad"


def test_store_roundtrip(signer, tmp_path):
    path = tmp_path / "x" / "godmode.license"
    assert state.current(path=path).status is Status.MISSING
    state.save(signer.token(), path)
    assert state.current(path=path, today=TODAY).status is Status.VALID
    assert state.remove(path) is True
    assert state.remove(path) is False
    assert check_token("junk").status is Status.INVALID


def test_config_home_default(monkeypatch):
    monkeypatch.delenv("HUNTKIT_CONFIG_HOME")
    assert state.config_home() == Path.home() / ".config" / "huntkit"


def test_real_key_is_embedded():
    from huntkit.godmode.licensing.keys import PUBLIC_KEYS

    assert len(base64.b64decode(PUBLIC_KEYS["k1"])) == 32


# ---- gate ------------------------------------------------------------------


def _set(monkeypatch, st):
    monkeypatch.setattr(gate, "current_state", lambda: st)


def test_gate(monkeypatch, real_license):
    free = gate.require("licensing")  # free feature: never blocks
    assert free.status is Status.MISSING
    with pytest.raises(typer.Exit) as exc:
        gate.require("http_intel")
    assert exc.value.exit_code == gate.EXIT_LICENSE

    _set(monkeypatch, evaluate(_lic(features=("ai_agents",)), TODAY))
    with pytest.raises(typer.Exit):
        gate.require("http_intel")

    _set(monkeypatch, evaluate(_lic(), TODAY))
    assert gate.require("http_intel").status is Status.VALID
    _set(monkeypatch, evaluate(_lic(expires=date(2026, 5, 25)), TODAY))
    assert gate.require("unknown_feature").status is Status.GRACE


def test_real_gate_reads_the_stored_license(signer):
    state.save(signer.token(expires=None))
    assert gate.current_state().status is Status.VALID


# ---- doctor ----------------------------------------------------------------


def test_doctor_license_states():
    assert check_license(evaluate(_lic(), TODAY)).state is CheckState.OK
    assert check_license(evaluate(_lic(expires=date(2026, 5, 25)), TODAY)).state is CheckState.WARN
    assert check_license(evaluate(_lic(expires=date(2026, 1, 2)), TODAY)).state is CheckState.FAIL
    assert check_license(LicenseState(Status.INVALID, reason="x")).state is CheckState.FAIL


# ---- CLI -------------------------------------------------------------------


@pytest.fixture
def wide(monkeypatch):
    monkeypatch.setattr(term.console, "_width", 200)


def test_cli_activate_status_deactivate(signer, tmp_path, wide):
    lic_file = tmp_path / "acme.license"
    lic_file.write_text(signer.token(expires=None) + "\n")

    result = runner.invoke(app, ["godmode", "license", "status"])
    assert result.exit_code == gate.EXIT_LICENSE and "no license" in result.output

    result = runner.invoke(app, ["godmode", "license", "activate", str(lic_file)])
    assert result.exit_code == 0, result.output
    assert "Acme Security" in result.stdout and "never" in result.stdout

    result = runner.invoke(app, ["godmode", "license", "status"])
    assert result.exit_code == 0 and "valid" in result.stdout

    result = runner.invoke(app, ["godmode", "status"])
    assert "valid: Acme Security" in result.stdout

    result = runner.invoke(app, ["godmode", "license", "deactivate"])
    assert "removed" in result.stdout
    result = runner.invoke(app, ["godmode", "license", "deactivate"])
    assert "no license was activated" in result.stdout


def test_cli_activate_accepts_raw_token_and_rejects_bad_ones(signer, wide):
    result = runner.invoke(app, ["godmode", "license", "activate", signer.token(expires=None)])
    assert result.exit_code == 0, result.output

    result = runner.invoke(app, ["godmode", "license", "activate", "HK1.bad.sig"])
    assert result.exit_code == gate.EXIT_LICENSE
    assert "not activated" in result.output


def test_cli_grace_and_expired(signer, wide, monkeypatch):
    in_grace = signer.token(expires=date.today().replace(day=1).isoformat(), grace_days=40)
    result = runner.invoke(app, ["godmode", "license", "activate", in_grace])
    assert result.exit_code == 0, result.output
    if date.today().day > 1:
        assert "grace" in result.output
    result = runner.invoke(app, ["godmode", "license", "status"])
    assert result.exit_code == 0

    expired = signer.token(issued="2020-01-01", expires="2020-02-01", grace_days=0)
    result = runner.invoke(app, ["godmode", "license", "activate", expired])
    assert result.exit_code == gate.EXIT_LICENSE

    state.save(expired)
    result = runner.invoke(app, ["godmode", "license", "status"])
    assert result.exit_code == gate.EXIT_LICENSE and "expired" in result.output


def test_paid_command_is_locked_without_license(real_license, tmp_path, monkeypatch, wide):
    monkeypatch.setenv("HUNTKIT_GENERAL_WORKSPACE_PATH", str(tmp_path))
    runner.invoke(app, ["init", "acme"])
    result = runner.invoke(app, ["godmode", "traffic", "endpoints"])
    assert result.exit_code == gate.EXIT_LICENSE
    assert "needs a God Mode license" in result.output


# ---- issuing script --------------------------------------------------------


def _script():
    path = Path(__file__).resolve().parents[2] / "scripts" / "godmode" / "issue_license.py"
    spec = importlib.util.spec_from_file_location("issue_license", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_issue_script_keygen_and_issue(tmp_path, monkeypatch, capsys, real_license):
    mod = _script()
    key_path = tmp_path / "k.pem"
    assert mod.main(["keygen", str(key_path)]) == 0
    public = capsys.readouterr().out.split("add to keys.py): ")[1].strip()
    with pytest.raises(FileExistsError):
        mod.keygen(key_path)

    out = tmp_path / "a.license"
    args = ["issue", "--key", str(key_path), "--kid", "k9", "--licensee", "Acme"]
    assert mod.main([*args, "--features", "http_intel, ai_agents", "--out", str(out)]) == 0
    lic = decode(out.read_text(), {"k9": public})
    assert lic.features == ("http_intel", "ai_agents")
    assert lic.grace_days == 14 and lic.expires is not None

    capsys.readouterr()
    assert mod.main([*args, "--days", "0", "--id", "hk-fixed"]) == 0
    lic = decode(capsys.readouterr().out.strip(), {"k9": public})
    assert lic.expires is None and lic.license_id == "hk-fixed"

    ledger = mod.read_ledger(tmp_path / "issued.jsonl")
    assert [e["licensee"] for e in ledger] == ["Acme", "Acme"]
    assert ledger[1]["license_id"] == "hk-fixed" and ledger[1]["expires"] is None
    assert ledger[0]["features"] == ["http_intel", "ai_agents"]
    assert all(len(e["token_sha256"]) == 64 and "token" not in e for e in ledger)
    assert out.read_text().strip() not in (tmp_path / "issued.jsonl").read_text()

    other = tmp_path / "elsewhere" / "ledger.jsonl"
    assert mod.main([*args, "--ledger", str(other), "--out", str(tmp_path / "b.license")]) == 0
    assert len(mod.read_ledger(other)) == 1
    capsys.readouterr()
    assert mod.main(["list", "--ledger", str(tmp_path / "issued.jsonl")]) == 0
    listed = capsys.readouterr().out.splitlines()
    assert len(listed) == 2 and "hk-fixed" in listed[1] and "never" in listed[1]
    assert mod.read_ledger(tmp_path / "missing.jsonl") == []

    not_ed = tmp_path / "rsa.pem"
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    ec_key = ec.generate_private_key(ec.SECP256R1())
    not_ed.write_bytes(
        ec_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(SystemExit, match="not an Ed25519"):
        mod.load_key(not_ed)


def test_bad_padding_and_non_object_payload():
    from huntkit.godmode.licensing.token import _license_from

    with pytest.raises(LicenseError, match="base64"):
        b64url_decode("A")
    with pytest.raises(LicenseError, match="not an object"):
        _license_from([])
