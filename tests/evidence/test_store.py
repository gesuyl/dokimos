from dokimos.evidence.store import EnvironmentManifest, RunStore, fresh_manifest


def test_run_dir_layout_and_naming(tmp_path):
    store = RunStore(base_dir=tmp_path)
    run = store.create("demoapp")
    assert run.root.parent == tmp_path
    assert run.root.name.startswith("assess-demoapp-")
    assert run.logs.is_dir() and run.evidence.is_dir()
    p = run.artifact("screenshots/launch.png")
    assert p.parent.is_dir() and p.parent.parent == run.evidence


def test_manifest_roundtrip_and_limitations(tmp_path):
    m = EnvironmentManifest(
        created="2026-08-30T00:00:00",
        dokimos_version="0.1.0",
        vphone_cli_version="1.0.0",
        vm_name="assess-demoapp-20260830-120000",
        guest_ip="192.168.64.23",
        install_route="trollstore",
        traffic_verified=True,
    )
    assert "Push notifications" in m.known_limitations[0]
    run = RunStore(base_dir=tmp_path).create("demoapp")
    run.write_manifest(m)
    loaded = EnvironmentManifest.from_json(run.manifest_path.read_text())
    assert loaded == m


def test_drive_status_defaults_none_and_roundtrips(tmp_path):
    m = EnvironmentManifest(created="2026-08-30T00:00:00", dokimos_version="0.1.0")
    assert m.drive_status is None, "static-only runs have no drive; absence is recorded as None"
    m.drive_status = "aborted-ambiguous-parse"
    run = RunStore(base_dir=tmp_path).create("demoapp")
    run.write_manifest(m)
    loaded = EnvironmentManifest.from_json(run.manifest_path.read_text())
    assert loaded.drive_status == "aborted-ambiguous-parse"


def test_bundle_id_defaults_none_and_roundtrips(tmp_path):
    """attach's run-dir target reads bundle_id from the manifest JSON — the
    field must survive a write/load cycle and default to None (VM-less runs)."""
    m = EnvironmentManifest(created="2026-09-01T00:00:00", dokimos_version="0.1.0")
    assert m.bundle_id is None
    m.bundle_id = "com.dokimos.fixture"
    run = RunStore(base_dir=tmp_path).create("demoapp")
    run.write_manifest(m)
    loaded = EnvironmentManifest.from_json(run.manifest_path.read_text())
    assert loaded.bundle_id == "com.dokimos.fixture"


def test_manifest_source_commit_roundtrips():
    m = fresh_manifest()
    m.source_commit = "a" * 40
    assert EnvironmentManifest.from_json(m.to_json()).source_commit == "a" * 40
    assert EnvironmentManifest.from_json(fresh_manifest().to_json()).source_commit is None


def test_same_second_creations_get_distinct_dirs(tmp_path, monkeypatch):
    """Two RunStore.create() calls inside one clock second must not share a
    directory (run-dir-same-second-collision.md — phase4-static flake)."""
    import datetime as _dt
    import types

    import dokimos.evidence.store as store_mod

    frozen_dt = type(
        "FrozenDT", (), {"now": staticmethod(lambda: _dt.datetime(2026, 9, 2, 23, 0, 5))}
    )
    frozen = types.SimpleNamespace(datetime=frozen_dt)
    monkeypatch.setattr(store_mod, "dt", frozen)
    store = RunStore(base_dir=tmp_path / "runs")
    first = store.create("app")
    second = store.create("app")
    assert first.root != second.root
    assert first.root.name == "assess-app-20260902-230005"
    assert second.root.name == "assess-app-20260902-230005-2"
    assert second.root.is_dir() and (second.root / "logs").is_dir()


def test_fresh_manifest_stamps_dokimos_commit(monkeypatch):
    from dokimos.evidence import store

    monkeypatch.setattr(store, "_repo_commit", lambda: "abc1234")
    m = store.fresh_manifest()
    assert m.dokimos_commit == "abc1234"
    m2 = store.EnvironmentManifest.from_json(m.to_json())
    assert m2.dokimos_commit == "abc1234"


def test_fresh_manifest_commit_resolver_failure_is_none(monkeypatch):
    from dokimos.evidence import store

    monkeypatch.setattr(store, "_repo_commit", lambda: None)
    assert store.fresh_manifest().dokimos_commit is None
