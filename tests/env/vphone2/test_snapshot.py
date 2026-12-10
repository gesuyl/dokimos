from __future__ import annotations

import base64
import json
import plistlib
from pathlib import Path

import pytest

from dokimos.env.vphone2.errors import GuestError
from dokimos.env.vphone2.session import VphoneSession
from dokimos.env.vphone2.snapshot import (
    SnapshotError,
    flush_preferences,
    keychain_items,
    list_files,
    locate_data_container,
    read_bytes,
    snapshot_container,
)
from tests.env.vphone2._fakes import FakeRpc


def _b64(data: bytes) -> dict:
    return {"content": base64.b64encode(data).decode(), "encoding": "base64", "truncated": False}


def test_locate_data_container() -> None:
    rpc = FakeRpc({"apps.data_dir": {"data_path": "/c", "bundle_id": "com.x"}})
    assert locate_data_container(VphoneSession(rpc), "com.x") == "/c"


def test_locate_data_container_absent() -> None:
    rpc = FakeRpc({"apps.data_dir": GuestError.from_rpc("not_found", "no such app")})
    assert locate_data_container(VphoneSession(rpc), "com.x") is None


def test_list_files_recurses_and_sorts() -> None:
    rpc = FakeRpc(
        {
            "files.list": [
                {
                    "entries": [
                        {"path": "/c/Library", "is_directory": True, "is_symlink": False},
                        {"path": "/c/Documents", "is_directory": True, "is_symlink": False},
                        {
                            "path": "/c/.metadata.plist",
                            "is_directory": False,
                            "is_symlink": False,
                            "size": 3,
                        },
                    ],
                    "truncated": False,
                },
                {
                    "entries": [
                        {
                            "path": "/c/Library/x.plist",
                            "is_directory": False,
                            "is_symlink": False,
                            "size": 7,
                        }
                    ],
                    "truncated": False,
                },
                {
                    "entries": [
                        {
                            "path": "/c/Documents/session.txt",
                            "is_directory": False,
                            "is_symlink": False,
                            "size": 5,
                        }
                    ],
                    "truncated": False,
                },
            ]
        }
    )
    entries = list_files(VphoneSession(rpc), "/c")
    assert entries == [
        ("/c/.metadata.plist", 3),
        ("/c/Documents/session.txt", 5),
        ("/c/Library/x.plist", 7),
    ]


def test_list_files_raises_on_error() -> None:
    rpc = FakeRpc({"files.list": GuestError.from_rpc("unavailable", "gone")})
    with pytest.raises(SnapshotError):
        list_files(VphoneSession(rpc), "/c")


def test_read_bytes_pages() -> None:
    rpc = FakeRpc(
        {
            "files.read": [
                {
                    "content": base64.b64encode(b"abc").decode(),
                    "encoding": "base64",
                    "truncated": True,
                    "next_offset": 3,
                },
                {
                    "content": base64.b64encode(b"def").decode(),
                    "encoding": "base64",
                    "truncated": False,
                },
            ]
        }
    )
    assert read_bytes(VphoneSession(rpc), "/c/f", 6) == b"abcdef"


def test_snapshot_container_shape(tmp_path: Path) -> None:
    pref = plistlib.dumps({"session-token": "tok_x"})
    rpc = FakeRpc(
        {
            "files.list": [
                {
                    "entries": [
                        {"path": "/c/Library", "is_directory": True, "is_symlink": False},
                        {"path": "/c/Documents", "is_directory": True, "is_symlink": False},
                        {
                            "path": "/c/.metadata.plist",
                            "is_directory": False,
                            "is_symlink": False,
                            "size": 4,
                        },
                    ],
                    "truncated": False,
                },
                {
                    "entries": [
                        {
                            "path": "/c/Library/Preferences/com.x.plist",
                            "is_directory": False,
                            "is_symlink": False,
                            "size": len(pref),
                        }
                    ],
                    "truncated": False,
                },
                {
                    "entries": [
                        {
                            "path": "/c/Documents/session.txt",
                            "is_directory": False,
                            "is_symlink": False,
                            "size": 5,
                        }
                    ],
                    "truncated": False,
                },
            ],
            "files.read": [_b64(b"meta"), _b64(b"tok_x"), _b64(pref)],
        }
    )
    out = snapshot_container(VphoneSession(rpc), "/c", tmp_path / "snap.json")
    data = json.loads(out.read_text())
    assert data["container"] == "/c"
    assert data["plist_encoding"] == "tagged-v1"
    assert {f["path"] for f in data["files"]} == {
        "/c/.metadata.plist",
        "/c/Documents/session.txt",
        "/c/Library/Preferences/com.x.plist",
    }
    assert data["texts"]["Documents/session.txt"] == "tok_x"
    assert data["plists"]["Library/Preferences/com.x.plist"] == {"session-token": "tok_x"}


def test_keychain_items() -> None:
    rpc = FakeRpc(
        {
            "keychain.list": {
                "count": 2,
                "items": [
                    {"class": "genp", "group": "apple", "protection": "dku", "valueSize": 10},
                    {
                        "class": "genp",
                        "group": "com.dokimos.fixture",
                        "protection": "dk",
                        "valueSize": 40,
                    },
                ],
            }
        }
    )
    rows = keychain_items(VphoneSession(rpc))
    assert [r["protection"] for r in rows] == ["dku", "dk"]
    assert rows[1]["group"] == "com.dokimos.fixture"


def test_flush_preferences_is_best_effort() -> None:
    rpc = FakeRpc(
        {
            "processes.list": {"processes": [{"pid": 42, "name": "cfprefsd"}]},
            "processes.kill": {},
        }
    )
    flush_preferences(VphoneSession(rpc))  # must not raise
    assert any(call[0] == "processes.kill" for call in rpc.calls)
