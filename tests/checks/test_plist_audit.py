# tests/checks/test_plist_audit.py
import json
import plistlib

from dokimos.checks.context import CAP_IPA, CheckContext
from dokimos.checks.plist_audit import CHECK
from dokimos.evidence.store import RunStore


def _ctx(tmp_path, info: dict) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    plist = run.root / "binary" / "Info.plist"
    plist.parent.mkdir(parents=True)
    plist.write_bytes(plistlib.dumps(info))
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=plist,
        bundle_id="x",
        provenance=None,
        capabilities=frozenset({CAP_IPA}),
    )


def test_clean_plist_yields_no_findings(tmp_path):
    assert CHECK.run(_ctx(tmp_path, {"CFBundleIdentifier": "x"})) == []


def test_permission_and_scheme_inventory(tmp_path):
    findings = CHECK.run(
        _ctx(
            tmp_path,
            {
                "NSCameraUsageDescription": "scan",
                "NSPhotoLibraryUsageDescription": "save",
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["myapp"]}],
            },
        )
    )
    inv = [f for f in findings if f.severity == "info"]
    assert len(inv) == 1 and "NSCameraUsageDescription" in inv[0].notes
    assert "myapp" in inv[0].notes
    assert "scheme:myapp" in inv[0].notes
    assert inv[0].id == "plist-inventory"
    assert inv[0].status == "confirmed"


def test_ats_arbitrary_loads_is_medium_confirmed(tmp_path):
    findings = CHECK.run(
        _ctx(tmp_path, {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}})
    )
    assert len(findings) == 1
    assert findings[0].severity == "medium" and findings[0].status == "confirmed"
    assert "ATS" in findings[0].title


# plistlib.dumps sorts dict keys, so a dict-built plist cannot exercise
# unsorted NSExceptionDomains order. This hand-written XML declares the
# domains out of alphabetical order on purpose (zulu, alpha, clean).
_UNSORTED_EXCEPTION_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSExceptionDomains</key>
        <dict>
            <key>zulu.example.com</key>
            <dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>
            <key>alpha.example.com</key>
            <dict><key>NSExceptionAllowsInsecureHTTPLoads</key><true/></dict>
            <key>clean.example.com</key>
            <dict><key>NSExceptionAllowsInsecureHTTPLoads</key><false/></dict>
        </dict>
    </dict>
</dict>
</plist>
"""


def _ctx_raw(tmp_path, xml: str) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    plist = run.root / "binary" / "Info.plist"
    plist.parent.mkdir(parents=True)
    plist.write_text(xml)
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "a.ipa",
        binary_path=tmp_path / "b",
        plist_path=plist,
        bundle_id="x",
        provenance=None,
        capabilities=frozenset({CAP_IPA}),
    )


def test_ats_exception_domains_sorted_per_domain_findings(tmp_path):
    findings = CHECK.run(_ctx_raw(tmp_path, _UNSORTED_EXCEPTION_PLIST))
    assert len(findings) == 2
    # Ids are keyed to each domain's 1-based rank in the sorted full
    # NSExceptionDomains list — the clean domain occupies rank 2, so the
    # insecure ones are ranks 1 and 3. Emission order is the sorted order
    # (alpha before zulu) even though the plist declares zulu first.
    assert [f.id for f in findings] == ["plist-ats-domain-1", "plist-ats-domain-3"]
    assert all(f.severity == "medium" and f.status == "confirmed" for f in findings)
    assert "alpha.example.com" in findings[0].title
    assert "zulu.example.com" in findings[1].title
    assert findings[0].notes == "NSExceptionDomains['alpha.example.com']"
    assert findings[1].notes == "NSExceptionDomains['zulu.example.com']"
    assert "clean.example.com" not in findings[0].title + findings[1].title


def _ctx_with_binary(tmp_path, info: dict, binary: bytes | None) -> CheckContext:
    run = RunStore(base_dir=tmp_path / "runs").create("t")
    plist = run.root / "binary" / "Info.plist"
    plist.parent.mkdir(parents=True)
    plist.write_bytes(plistlib.dumps(info))
    if binary is not None:
        (run.root / "binary" / "App").write_bytes(binary)
    return CheckContext(
        run=run,
        ipa_path=tmp_path / "a.ipa",
        binary_path=run.root / "binary" / "App",
        plist_path=plist,
        bundle_id="x",
        provenance=None,
        capabilities=frozenset({CAP_IPA}),
    )


def test_empty_usage_description_with_api_hit_is_confirmed(tmp_path):
    binary = b"\x00CLLocationManager somewhere in strings\x00"
    findings = CHECK.run(
        _ctx_with_binary(
            tmp_path,
            {
                "NSLocationWhenInUseUsageDescription": "   ",
            },
            binary,
        )
    )
    purpose = [f for f in findings if f.id.startswith("plist-purpose-")]
    assert len(purpose) == 1
    assert purpose[0].status == "confirmed" and purpose[0].severity == "medium"
    assert purpose[0].mastg_refs == ("MASTG-TEST-0360",)


def test_missing_usage_description_with_api_hit_is_needs_manual(tmp_path):
    binary = b"\x00CLLocationManager somewhere in strings\x00"
    findings = CHECK.run(_ctx_with_binary(tmp_path, {}, binary))
    purpose = [f for f in findings if f.id.startswith("plist-purpose-")]
    assert len(purpose) == 1 and purpose[0].status == "needs-manual-review"


def test_no_api_hit_no_purpose_finding(tmp_path):
    binary = b"\x00nothing curated in this string\x00"
    assert [
        f
        for f in CHECK.run(_ctx_with_binary(tmp_path, {}, binary))
        if f.id.startswith("plist-purpose-")
    ] == []


def test_missing_binary_degrades_to_no_purpose_analysis(tmp_path):
    findings = CHECK.run(_ctx_with_binary(tmp_path, {}, binary=None))
    assert [f for f in findings if f.id.startswith("plist-purpose-")] == []


def test_present_nonempty_usage_description_no_purpose_finding(tmp_path):
    binary = b"\x00PHPhotoLibrary somewhere in strings\x00"
    findings = CHECK.run(
        _ctx_with_binary(
            tmp_path, {"NSPhotoLibraryUsageDescription": "save photos for reports"}, binary
        )
    )
    assert [f for f in findings if f.id.startswith("plist-purpose-")] == []


def test_camera_indicator_does_not_leak_photo_library_purpose(tmp_path):
    # UIImagePicker was dropped as a photo-library needle: it is a substring
    # of UIImagePickerController, so a camera-only binary must not raise a
    # photo-library purpose lead.
    binary = b"\x00UIImagePickerController somewhere in strings\x00"
    findings = CHECK.run(_ctx_with_binary(tmp_path, {}, binary))
    assert [f.id for f in findings if f.id.startswith("plist-purpose-")] == [
        "plist-purpose-nscamera"
    ]


def test_purpose_notes_name_only_matched_needles(tmp_path):
    binary = b"\x00AVAudioSession somewhere in strings\x00"
    findings = CHECK.run(_ctx_with_binary(tmp_path, {}, binary))
    purpose = [f for f in findings if f.id == "plist-purpose-nsmicrophone"]
    assert len(purpose) == 1
    assert "AVAudioSession" in purpose[0].notes
    assert "AVAudioRecorder" not in purpose[0].notes


def test_ats_exception_table_lands_in_evidence(tmp_path):
    info = {
        "NSAppTransportSecurity": {
            "NSExceptionDomains": {
                "cleartext.dokimos.test": {
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                    "NSIncludesSubdomains": True,
                    "NSExceptionMinimumTLSVersion": "TLSv1.0",
                },
                "strict.dokimos.test": {"NSIncludesSubdomains": False},
            }
        },
    }
    ctx = _ctx_with_binary(tmp_path, info, binary=None)
    CHECK.run(ctx)
    data = json.loads((ctx.run.root / "evidence/plist/inventory.json").read_text())
    rows = {r["domain"]: r for r in data["ats_exceptions"]}
    assert rows["cleartext.dokimos.test"]["allows_insecure"] is True
    assert rows["cleartext.dokimos.test"]["minimum_tls"] == "TLSv1.0"
    assert rows["strict.dokimos.test"]["allows_insecure"] is False


def test_url_type_roles_in_inventory(tmp_path):
    info = {
        "CFBundleURLTypes": [
            {
                "CFBundleURLName": "com.dokimos.fixture",
                "CFBundleURLRole": "Editor",
                "CFBundleURLSchemes": ["vulnfixture"],
            },
        ]
    }
    findings = CHECK.run(_ctx_with_binary(tmp_path, info, binary=None))
    inv = next(f for f in findings if f.id == "plist-inventory")
    assert "vulnfixture" in inv.notes and "Editor" in inv.notes
    assert "universal links" in inv.notes
