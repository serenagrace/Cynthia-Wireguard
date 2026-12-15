import base64
import ipaddress
import json
from types import SimpleNamespace

import pytest

from cynthia_wireguard import setup

PRIVATE = base64.b64encode(b"a" * 32)
PUBLIC = base64.b64encode(b"b" * 32)


@pytest.fixture
def isolated_setup(tmp_path, monkeypatch):
    paths = {
        "WIREGUARD_DIR": tmp_path / "etc/wireguard",
        "SETTINGS": tmp_path / "etc/cynthia-wireguard.json",
        "STATE_DIR": tmp_path / "state",
        "HELPER": tmp_path / "libexec/cynthia-wireguard",
        "SUDOERS": tmp_path / "sudoers/cynthia-wireguard",
        "UNIT": tmp_path / "systemd/cynthia-wireguard-restore.service",
    }
    for name, path in paths.items():
        monkeypatch.setattr(setup, name, path)

    def secure_directory(path, mode, private=False):
        if not path.exists():
            path.mkdir(parents=True, mode=mode)

    monkeypatch.setattr(setup, "secure_directory", secure_directory)
    monkeypatch.setattr(setup, "install_requirements", lambda: None)
    monkeypatch.setattr(setup, "check_network", lambda network: None)
    commands = []

    def run(*args, input_data=None):
        commands.append((args, input_data))
        if args == (setup.WG, "genkey"):
            return PRIVATE + b"\n"
        if args == (setup.WG, "pubkey"):
            assert input_data == PRIVATE + b"\n"
            return PUBLIC + b"\n"
        return b""

    monkeypatch.setattr(setup, "run", run)
    values = (
        "wg1",
        ipaddress.ip_network("10.77.0.0/24"),
        ipaddress.ip_address("10.77.0.1"),
        51820,
        "cynthia",
    )
    return paths, values, commands


def test_setup_generates_private_config_without_starting_network(
    isolated_setup, capsys
):
    paths, values, commands = isolated_setup
    setup.setup(values)
    config = paths["WIREGUARD_DIR"] / "wg1.conf"
    assert b"PrivateKey = " + PRIVATE in config.read_bytes()
    assert config.stat().st_mode & 0o777 == 0o600
    assert (paths["WIREGUARD_DIR"] / "wg1.pub").read_bytes() == PUBLIC + b"\n"
    assert json.loads(paths["SETTINGS"].read_text()) == {
        "interface": "wg1",
        "subnet": "10.77.0.0/24",
        "server_address": "10.77.0.1",
    }
    assert paths["STATE_DIR"].stat().st_mode & 0o777 == 0o700
    assert paths["HELPER"].stat().st_mode & 0o777 == 0o755
    assert paths["SUDOERS"].stat().st_mode & 0o777 == 0o440
    assert paths["SUDOERS"].read_text().endswith(f'{paths["HELPER"]} ""\n')
    unit = paths["UNIT"].read_text()
    assert unit.count("wg-quick@wg1.service") == 3
    assert "wg-quick@wg0.service" not in unit
    assert (
        (setup.SYSTEMCTL, "enable", "cynthia-wireguard-restore.service"),
        None,
    ) in commands
    assert not any("start" in args for args, _ in commands)
    output = capsys.readouterr()
    assert PRIVATE.decode() not in output.out + output.err
    assert PUBLIC.decode() in output.out


def test_setup_refuses_existing_or_symlinked_files(isolated_setup):
    paths, values, commands = isolated_setup
    paths["SETTINGS"].parent.mkdir(parents=True)
    target = paths["SETTINGS"].parent / "original"
    target.write_text("unchanged")
    paths["SETTINGS"].symlink_to(target)
    with pytest.raises(setup.SetupError, match="manual review"):
        setup.setup(values)
    assert target.read_text() == "unchanged"
    assert not commands
    assert not paths["STATE_DIR"].exists()


def test_invalid_sudoers_never_installed(isolated_setup, monkeypatch):
    paths, _, _ = isolated_setup
    paths["SUDOERS"].parent.mkdir(parents=True)

    def fail(*args, **kwargs):
        raise setup.SetupError("visudo failed")

    monkeypatch.setattr(setup, "run", fail)
    with pytest.raises(setup.SetupError, match="visudo failed"):
        setup.write_sudoers("cynthia")
    assert not list(paths["SUDOERS"].parent.iterdir())


def test_subnet_overlap_is_rejected(monkeypatch):
    def run(*args, **kwargs):
        if args[2] == "route":
            return json.dumps([{"dst": "default"}, {"dst": "10.77.0.0/16"}]).encode()
        return b"[]"

    monkeypatch.setattr(setup, "run", run)
    with pytest.raises(setup.SetupError, match="overlaps"):
        setup.check_network(ipaddress.ip_network("10.77.0.0/24"))
    setup.check_network(ipaddress.ip_network("10.78.0.0/24"))
    monkeypatch.setattr(
        setup,
        "run",
        lambda *args: (
            b"[]"
            if args[2] == "route"
            else b'[{"addr_info":[{"local":"10.78.0.2","prefixlen":24}]}]'
        ),
    )
    with pytest.raises(setup.SetupError, match="overlaps"):
        setup.check_network(ipaddress.ip_network("10.78.0.0/24"))


def test_settings_reject_invalid_subnet_interface_and_root(monkeypatch):
    monkeypatch.setattr(
        setup.pwd, "getpwnam", lambda user: SimpleNamespace(pw_uid=1000)
    )
    assert setup.settings("wg0", "10.77.0.0/24", "10.77.0.1", "51820", "cynthia")
    for values in (
        ("wg0/evil", "10.77.0.0/24", "10.77.0.1", "51820", "cynthia"),
        ("wg0", "8.8.8.0/24", "8.8.8.1", "51820", "cynthia"),
        ("wg0", "10.77.0.0/24", "10.77.0.0", "51820", "cynthia"),
        ("wg0", "10.77.0.0/24", "10.77.0.1", "65536", "cynthia"),
        ("wg0", "10.77.0.0/24", "10.77.0.1", "51820", "bad\nname"),
    ):
        with pytest.raises(setup.SetupError):
            setup.settings(*values)
    monkeypatch.setattr(setup.pwd, "getpwnam", lambda user: SimpleNamespace(pw_uid=0))
    with pytest.raises(setup.SetupError, match="unprivileged"):
        setup.settings("wg0", "10.77.0.0/24", "10.77.0.1", "51820", "root")
