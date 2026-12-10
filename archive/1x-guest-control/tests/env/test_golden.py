from dokimos.env.golden import verify_golden


class FakeSsh:
    def __init__(self, *, installed=True, manifest='{"protocol":1}', listening=True):
        self.installed = installed
        self.manifest = manifest
        self.listening = listening

    def run(self, cmd, timeout=None):
        if cmd.startswith("dpkg -s"):
            if not self.installed:
                return (1, "", "no such package")
            return (0, "Status: install ok installed\nVersion: 0.1.0\n", "")
        if cmd.startswith("cat"):
            return (0, (self.manifest + "\n") if self.manifest else "", "")
        if "netstat" in cmd:
            return (0, "tcp4 *.29100 LISTEN\n" if self.listening else "", "")
        return (0, "", "")


def test_ok_when_installed_and_listening():
    report = verify_golden(FakeSsh())
    assert report.ok
    assert report.version == "0.1.0"
    assert report.protocol == 1


def test_missing_package_is_a_problem():
    report = verify_golden(FakeSsh(installed=False))
    assert not report.ok
    assert any("not installed" in problem for problem in report.problems)


def test_missing_manifest_is_a_problem():
    report = verify_golden(FakeSsh(manifest=""))
    assert not report.ok
    assert any("manifest" in problem.lower() for problem in report.problems)


def test_protocol_mismatch_is_a_problem():
    report = verify_golden(FakeSsh(manifest='{"protocol": 999}'))
    assert not report.ok
    assert any("protocol mismatch" in problem for problem in report.problems)


def test_not_listening_is_a_problem():
    report = verify_golden(FakeSsh(listening=False))
    assert not report.ok
    assert any("listening" in problem for problem in report.problems)


def test_invalid_manifest_json_is_a_problem():
    report = verify_golden(FakeSsh(manifest="{not json"))
    assert not report.ok
    assert any("JSON" in problem for problem in report.problems)
