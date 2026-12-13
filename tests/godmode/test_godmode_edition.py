import pytest

from huntkit import __version__
from huntkit.godmode import (
    EDITION,
    FEATURES,
    MIN_CORE,
    FeatureStatus,
    available_features,
    core_compatible,
    edition_info,
    get_feature,
    parse_version,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("0.4.0", (0, 4, 0)),
        ("v0.5.0", (0, 5, 0)),
        ("0.5.0-dev", (0, 5, 0)),
        ("0.5.0rc1", (0, 5, 0)),
        ("1.2", (1, 2, 0)),
        ("2", (2, 0, 0)),
        ("  0.4.1 ", (0, 4, 1)),
        ("dev", None),
        ("", None),
    ],
)
def test_parse_version(text, expected):
    assert parse_version(text) == expected


def test_current_core_is_compatible():
    assert core_compatible(__version__)
    assert core_compatible()


@pytest.mark.parametrize("version", ["0.3.9", "0.1.0", "garbage", ""])
def test_old_or_unreadable_core_is_not_compatible(version):
    assert not core_compatible(version)


@pytest.mark.parametrize("version", ["0.4.0", "0.5.0-dev", "1.0.0"])
def test_newer_core_is_compatible(version):
    assert core_compatible(version)


def test_min_core_matches_current_release_line():
    # the edition must never require a core newer than the one it ships with
    assert parse_version(__version__) >= MIN_CORE


def test_edition_info_describes_the_build():
    info = edition_info()
    assert info.edition == EDITION == "godmode"
    assert info.title == "God Mode"
    assert info.core_version == __version__
    assert info.core_ok is True
    assert info.license == "none activated"  # isolated config home has no license
    assert edition_info(license="valid: x").license == "valid: x"


def test_edition_info_flags_an_old_core():
    assert edition_info("0.3.0").core_ok is False


def test_feature_ids_are_unique_and_lowercase():
    ids = [f.id for f in FEATURES]
    assert len(ids) == len(set(ids))
    assert all(i == i.lower() and " " not in i for i in ids)


def test_catalog_is_in_milestone_order():
    milestones = [f.milestone for f in FEATURES]
    assert milestones == sorted(milestones)
    assert all(m.startswith("G") and m[1:].isdigit() for m in milestones)


def test_only_the_skeleton_is_available_in_g0():
    # status must never claim a feature that is not built
    assert [f.id for f in available_features()] == [
        "godmode_core",
        "http_intel",
        "licensing",
        "burp_bridge",
        "ai_agents",
        "advanced_testing",
        "evidence_engine",
        "attack_graph",
        "web_dashboard",
    ]
    core = get_feature("godmode_core")
    assert core is not None and core.available
    assert core.status is FeatureStatus.AVAILABLE


def test_get_feature_is_case_insensitive():
    assert get_feature("HTTP_INTEL") is get_feature("http_intel")
    assert get_feature(" burp_bridge ") is not None
    assert get_feature("nope") is None


def test_prerequisites_are_known_to_doctor():
    known = {"java", "policy_gateway"}
    for f in FEATURES:
        assert set(f.requires) <= known, f.id
