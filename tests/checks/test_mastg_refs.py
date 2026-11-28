import importlib

import pytest


@pytest.mark.parametrize(
    ("module", "expected"),
    [
        ("secrets", ("MASTG-TEST-0213",)),
        ("hardening", ("MASTG-TEST-0228", "MASTG-TEST-0229", "MASTG-TEST-0230")),
        ("plist_audit", ("MASTG-TEST-0322", "MASTG-TEST-0342", "MASTG-TEST-0360")),
        ("entitlements", ("MASTG-TEST-0261", "MASTG-TEST-0362")),
        ("api_usage", ("MASTG-TEST-0215", "MASTG-TEST-0240", "MASTG-TEST-0401", "MASTG-TEST-0211")),
        (
            "source_scan",
            (
                "MASTG-TEST-0214",
                "MASTG-TEST-0297",
                "MASTG-TEST-0300",
                "MASTG-TEST-0311",
                "MASTG-TEST-0321",
                "MASTG-TEST-0331",
                "MASTG-TEST-0335",
                "MASTG-TEST-0343",
                "MASTG-TEST-0344",
                "MASTG-TEST-0379",
                "MASTG-TEST-0380",
                "MASTG-TEST-0386",
                "MASTG-TEST-0396",
                "MASTG-TEST-0397",
            ),
        ),
        ("storage", ("MASTG-TEST-0302",)),
        ("keychain", ()),
        ("pinning", ("MASTG-TEST-0385",)),
        ("cleartext", ("MASTG-TEST-0348",)),
    ],
)
def test_check_mastg_refs_pinned(module, expected):
    check = importlib.import_module(f"dokimos.checks.{module}").CHECK
    assert check.mastg_refs == expected


def test_every_registered_ref_exists_in_the_catalog():
    from dokimos.checks.registry import CHECKS
    from dokimos.mastg.catalog import load_catalog

    known = load_catalog().by_id()
    for check in CHECKS:
        for ref in check.mastg_refs:
            assert ref in known, f"{check.name} references unknown {ref}"
