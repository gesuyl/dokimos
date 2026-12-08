# tests/pipeline/test_snapshots.py
import hashlib
import json
import plistlib
from datetime import datetime
from pathlib import Path

import pytest

from dokimos.pipeline.snapshots import (
    MAX_PULL_BYTES,
    SnapshotError,
    flush_preferences,
    locate_data_container,
    snapshot_container,
)

BUNDLE = "com.dokimos.fixture"
TOKEN = "tok_0f8e7d6c-1111-2222-3333-444455556666"


class FakeSsh:
    """Answers by command prefix: the MCMM marker loop, find/stat listing,
    and get_file for the session file + preferences plist."""

    def __init__(self, tmp: Path):
        self._tmp = tmp

    def run(self, cmd, timeout=None):
        if cmd.startswith("for d in"):
            meta = plistlib.dumps({"MCMMetadataIdentifier": BUNDLE})
            other = plistlib.dumps({"MCMMetadataIdentifier": "other.app"})
            return (
                0,
                (
                    "DIR:/var/mobile/Containers/Data/Application/AAAA/\n" + meta.hex() + "\n"
                    "DIR:/var/mobile/Containers/Data/Application/BBBB/\n" + other.hex() + "\n"
                ),
                "",
            )
        if cmd.startswith("files=$(find"):
            return (
                0,
                (
                    "/var/mobile/Containers/Data/Application/AAAA/Documents/session.txt|28\n"
                    "/var/mobile/Containers/Data/Application/AAAA/Library/Preferences/"
                    f"{BUNDLE}.plist|180\n"
                    "FIND_RC:0\n"
                ),
                "",
            )
        raise AssertionError(f"unexpected cmd {cmd!r}")

    def get_file(self, remote, local, timeout=None):
        if remote.endswith("session.txt"):
            local.write_bytes(TOKEN.encode())
        elif remote.endswith(".plist"):
            local.write_bytes(plistlib.dumps({"session-token": TOKEN}))

    def close(self):
        pass


def test_flush_preferences_sends_the_daemon_a_term(tmp_path):
    """A just-written UserDefaults value lives in cfprefsd's memory until the
    daemon flushes; the snapshot must signal a flush (SIGTERM) first."""
    commands: list[str] = []

    class RecordingSsh:
        def run(self, cmd, timeout=None):
            commands.append(cmd)
            return 0, "", ""

    flush_preferences(RecordingSsh())
    assert len(commands) == 1
    assert "killall" in commands[0] and "cfprefsd" in commands[0]
    assert "-TERM" in commands[0], "the flush is SIGTERM; -9 would drop the write"


def test_flush_preferences_never_raises_on_a_dead_ssh():
    class DeadSsh:
        def run(self, cmd, timeout=None):
            raise TimeoutError("ssh stalled")

    flush_preferences(DeadSsh())  # degraded flush, never a run failure


def test_locate_matches_bundle_id(tmp_path):
    ssh = FakeSsh(tmp_path)
    assert locate_data_container(ssh, BUNDLE) == "/var/mobile/Containers/Data/Application/AAAA/"
    assert locate_data_container(ssh, "not.installed") is None


def test_snapshot_records_files_texts_plists(tmp_path):
    ssh = FakeSsh(tmp_path)
    out = tmp_path / "after.json"
    path = snapshot_container(ssh, "/var/mobile/Containers/Data/Application/AAAA/", out)
    assert path == out and out.is_file()

    snap = json.loads(out.read_text())
    files = {f["path"].split("/Application/AAAA/")[-1]: f for f in snap["files"]}
    assert files["Documents/session.txt"]["size"] == 28
    assert files["Documents/session.txt"]["sha256"] == hashlib.sha256(TOKEN.encode()).hexdigest()
    assert any(p.endswith(".plist") for p in snap["plists"])
    assert snap["plists"][next(iter(snap["plists"]))]["session-token"] == TOKEN


@pytest.mark.parametrize("fmt", [plistlib.FMT_XML, plistlib.FMT_BINARY])
def test_snapshot_encodes_plist_types_without_inlining_xml(tmp_path, fmt):
    class TypedSsh(FakeSsh):
        def get_file(self, remote, local, timeout=None):
            if not remote.endswith(".plist"):
                return super().get_file(remote, local, timeout)
            settings = {
                "nested": [datetime(2026, 9, 1, 2, 3, 4), b"\0\xff", float("inf")],
                "literal": {"$plist": ["data", "00ff"]},
            }
            if fmt == plistlib.FMT_BINARY:
                settings["uid"] = plistlib.UID(25)
            local.write_bytes(plistlib.dumps(settings, fmt=fmt))

    ssh = TypedSsh(tmp_path)
    container = "/var/mobile/Containers/Data/Application/AAAA/"
    out = snapshot_container(ssh, container, tmp_path / "before.json")
    repeated = snapshot_container(ssh, container, tmp_path / "after.json")
    assert out.read_bytes() == repeated.read_bytes()
    snap = json.loads(out.read_text())
    rel = f"Library/Preferences/{BUNDLE}.plist"
    assert rel not in snap["texts"]
    values = snap["plists"][rel]
    assert values["nested"] == [
        {"$plist": ["date", "2026-09-01T02:03:04"]},
        {"$plist": ["data", "00ff"]},
        {"$plist": ["real", "inf"]},
    ]
    assert values["literal"] != values["nested"][1]
    if fmt == plistlib.FMT_BINARY:
        assert values["uid"] == {"$plist": ["uid", 25]}


def test_snapshot_keeps_malformed_preference_as_text(tmp_path):
    class MalformedSsh(FakeSsh):
        def get_file(self, remote, local, timeout=None):
            if not remote.endswith(".plist"):
                return super().get_file(remote, local, timeout)
            local.write_text("<?xml version='1.0'?><plist><dict>")

    out = snapshot_container(
        MalformedSsh(tmp_path),
        "/var/mobile/Containers/Data/Application/AAAA/",
        tmp_path / "out.json",
    )
    snap = json.loads(out.read_text())
    rel = f"Library/Preferences/{BUNDLE}.plist"
    assert rel not in snap["plists"]
    assert snap["texts"][rel] == "<?xml version='1.0'?><plist><dict>"


def test_snapshot_raises_when_find_fails(tmp_path):
    class FindFailsSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            if cmd.startswith("files=$(find"):
                # Pipeline rc is 0 (the while loop's status) — only the
                # FIND_RC sentinel says find itself failed.
                return (
                    0,
                    "FIND_RC:1\n",
                    "find: /var/mobile/Containers/Data/Application/ZZZZ/: "
                    "No such file or directory",
                )
            return super().run(cmd, timeout)

    out = tmp_path / "broken.json"
    with pytest.raises(SnapshotError) as excinfo:
        snapshot_container(
            FindFailsSsh(tmp_path), "/var/mobile/Containers/Data/Application/ZZZZ/", out
        )
    assert "rc=1" in str(excinfo.value)
    assert excinfo.value.diagnosis
    assert not out.is_file()  # an env failure must never become an empty snapshot


def test_snapshot_container_without_trailing_slash(tmp_path):
    ssh = FakeSsh(tmp_path)
    out = tmp_path / "noslash.json"
    snapshot_container(ssh, "/var/mobile/Containers/Data/Application/AAAA", out)
    snap = json.loads(out.read_text())
    assert "Documents/session.txt" in snap["texts"]
    assert any(k.startswith("Library/Preferences/") for k in snap["plists"])


def test_snapshot_skips_pathless_listing_lines(tmp_path):
    class JunkLineSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            if cmd.startswith("files=$(find"):
                rc, out, err = super().run(cmd, timeout)
                return rc, out.replace("FIND_RC:0", "28\nFIND_RC:0"), err
            return super().run(cmd, timeout)

    out = tmp_path / "junk.json"
    snap = json.loads(
        snapshot_container(
            JunkLineSsh(tmp_path), "/var/mobile/Containers/Data/Application/AAAA/", out
        ).read_text()
    )
    assert len(snap["files"]) == 2


def test_snapshot_records_listed_path_when_size_is_unavailable(tmp_path):
    class UnavailableSizeSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            rc, out, err = super().run(cmd, timeout)
            return rc, out.replace("session.txt|28", "session.txt|"), err

    container = "/var/mobile/Containers/Data/Application/AAAA/"
    out = snapshot_container(UnavailableSizeSsh(tmp_path), container, tmp_path / "out.json")
    snap = json.loads(out.read_text())
    assert snap["skipped"] == [
        {"path": container + "Documents/session.txt", "error": "guest file size unavailable"}
    ]


def test_snapshot_records_per_file_pull_race_and_continues(tmp_path):

    class RacingSsh(FakeSsh):
        def get_file(self, remote, local, timeout=None):
            if "savedState" in remote or "data.data" in remote:
                raise FileNotFoundError(remote)
            super().get_file(remote, local)

    racing_listing = (
        "/var/mobile/Containers/Data/Application/AAAA/Documents/session.txt|28\n"
        "/var/mobile/Containers/Data/Application/AAAA/Library/Saved Application State/"
        "com.dokimos.fixture.savedState/ABC/data.data|512\n"
        "FIND_RC:0\n"
    )

    class ssh(RacingSsh):
        def run(self, cmd, timeout=None):
            if cmd.startswith("files=$(find"):
                return 0, racing_listing, ""
            return super().run(cmd, timeout)

    out = tmp_path / "before.json"
    path = snapshot_container(ssh(tmp_path), "/var/mobile/Containers/Data/Application/AAAA/", out)
    snap = json.loads(path.read_text())
    assert len(snap["files"]) == 1, "the healthy file is still inventoried"
    assert snap["texts"]["Documents/session.txt"] == TOKEN
    assert len(snap["skipped"]) == 1
    assert snap["skipped"][0]["path"].endswith("data.data")
    assert "FileNotFoundError" in snap["skipped"][0]["error"]


def test_snapshot_never_pulls_oversized_files(tmp_path):

    class OversizedSsh(FakeSsh):
        def __init__(self, tmp: Path):
            super().__init__(tmp)
            self.pulled: list[str] = []

        def run(self, cmd, timeout=None):
            if cmd.startswith("files=$(find"):
                listing = (
                    "/var/mobile/Containers/Data/Application/AAAA/Documents/session.txt|28\n"
                    "/var/mobile/Containers/Data/Application/AAAA/Library/Caches/"
                    f"big.blob|{MAX_PULL_BYTES + 1}\n"
                    "FIND_RC:0\n"
                )
                return 0, listing, ""
            return super().run(cmd, timeout)

        def get_file(self, remote, local, timeout=None):
            self.pulled.append(remote)
            super().get_file(remote, local)

    out = tmp_path / "before.json"
    ssh = OversizedSsh(tmp_path)
    snap = json.loads(
        snapshot_container(ssh, "/var/mobile/Containers/Data/Application/AAAA/", out).read_text()
    )
    by_path = {f["path"]: f for f in snap["files"]}
    big = next(p for p in by_path if p.endswith("big.blob"))
    assert by_path[big]["size"] == MAX_PULL_BYTES + 1
    assert "sha256" not in by_path[big]  # hashless schema: over the cap
    assert "sha256" in next(f for f in snap["files"] if f["path"].endswith("session.txt"))
    assert not any(p.endswith("big.blob") for p in ssh.pulled)
    assert ssh.pulled, "the healthy small file is still pulled"


def test_snapshot_pulls_file_exactly_at_cap(tmp_path):
    """The cap is inclusive: a file of exactly MAX_PULL_BYTES is pulled."""

    class AtCapSsh(FakeSsh):
        def run(self, cmd, timeout=None):
            if cmd.startswith("files=$(find"):
                return (
                    0,
                    "/var/mobile/Containers/Data/Application/AAAA/Library/Caches/"
                    f"edge.bin|{MAX_PULL_BYTES}\nFIND_RC:0\n",
                    "",
                )
            return super().run(cmd, timeout)

        def get_file(self, remote, local, timeout=None):
            local.write_bytes(b"\0" * MAX_PULL_BYTES)

    out = tmp_path / "edge.json"
    path = snapshot_container(
        AtCapSsh(tmp_path), "/var/mobile/Containers/Data/Application/AAAA/", out
    )
    snap = json.loads(path.read_text())
    assert len(snap["files"]) == 1
    assert "sha256" in snap["files"][0]
