import asyncio
import base64
import ipaddress
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cynthia.utils.ipc import DaemonUnavailable
from host_support import cynthia_host, cynthia_ipc

from cynthia_wireguard import applications
from cynthia_wireguard import privileged as helper
from cynthia_wireguard.daemon import WireGuardDaemon

PUBLIC = base64.b64encode(b"a" * 32).decode()
SECOND = base64.b64encode(b"b" * 32).decode()


@pytest.fixture
def isolated_helper(tmp_path, monkeypatch):
    root = tmp_path / "wireguard"
    root.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    config = root / "wg0.conf"
    config.write_text(
        "[Interface]\nAddress = 10.77.0.1/24\nPrivateKey = synthetic-secret\n"
        "[Peer]\nPublicKey = unmanaged\nAllowedIPs = 10.77.0.2/32\n"
    )
    monkeypatch.setattr(helper, "WIREGUARD_DIR", root)
    monkeypatch.setattr(helper, "STATE_DIR", state)
    monkeypatch.setattr(helper, "read_private", lambda path: path.read_bytes())
    monkeypatch.setattr(helper, "private_directory", lambda path: None)
    monkeypatch.setattr(
        helper,
        "load_settings",
        lambda: (
            "wg0",
            ipaddress.ip_network("10.77.0.0/24"),
            ipaddress.ip_address("10.77.0.1"),
        ),
    )
    monkeypatch.setattr(helper, "interface_active", lambda interface: False)
    firewall = {"paused": False, "events": []}

    def set_firewall(interface, paused):
        firewall["events"].append(paused)
        firewall["paused"] = paused

    monkeypatch.setattr(helper, "set_firewall", set_firewall)
    monkeypatch.setattr(helper, "paused", lambda interface: firewall["paused"])
    return config, state, firewall


def test_add_remove_and_reconcile_persistent_peers(isolated_helper):
    config, state, _ = isolated_helper
    result = helper.operate({"operation": "add", "name": "Phone", "public_key": PUBLIC})
    assert result["address"] == "10.77.0.3"
    assert PUBLIC in config.read_text()
    assert "synthetic-secret" not in json.dumps(result)
    with pytest.raises(helper.HelperError, match="already exists"):
        helper.operate({"operation": "add", "name": "phone", "public_key": SECOND})
    with pytest.raises(helper.HelperError, match="Confirm"):
        helper.operate({"operation": "remove", "name": "Phone", "confirmed": False})
    assert PUBLIC in config.read_text()
    helper.operate({"operation": "remove", "name": "Phone", "confirmed": True})
    assert PUBLIC not in config.read_text()
    saved = json.loads((state / "state.json").read_text())
    assert PUBLIC in saved["revoked"]
    helper.operate({"operation": "restore"})
    assert PUBLIC not in config.read_text()


def test_pause_blocks_before_persisting_and_resume(isolated_helper, monkeypatch):
    _, state, firewall = isolated_helper
    save = helper.save_state

    def check_save(value):
        if value["paused"]:
            assert firewall["paused"]
        save(value)

    monkeypatch.setattr(helper, "save_state", check_save)
    helper.operate({"operation": "control", "action": "pause", "confirmed": True})
    assert firewall["paused"]
    assert json.loads((state / "state.json").read_text())["paused"]
    helper.operate({"operation": "control", "action": "resume", "confirmed": True})
    assert not firewall["paused"]
    assert not json.loads((state / "state.json").read_text())["paused"]


def test_active_peer_add_remove_uses_validated_commands(isolated_helper, monkeypatch):
    calls = []
    monkeypatch.setattr(helper, "interface_active", lambda interface: True)

    def command(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout=b"")

    monkeypatch.setattr(helper, "command", command)
    helper.operate({"operation": "add", "name": "Phone", "public_key": PUBLIC})
    assert (
        helper.WG,
        "set",
        "wg0",
        "peer",
        PUBLIC,
        "allowed-ips",
        "10.77.0.3/32",
    ) in calls
    helper.operate({"operation": "remove", "name": "Phone", "confirmed": True})
    assert (helper.WG, "set", "wg0", "peer", PUBLIC, "remove") in calls


def test_status_reports_revocation_pending_and_reconcile_retries(
    isolated_helper, monkeypatch
):
    _, state, _ = isolated_helper
    (state / "state.json").write_text(
        json.dumps({"paused": False, "peers": [], "revoked": [PUBLIC]})
    )
    monkeypatch.setattr(helper, "interface_active", lambda interface: True)
    calls = []

    def command(*args, **kwargs):
        calls.append(args)
        if args[-1] == "public-key":
            output = (SECOND + "\n").encode()
        elif args[-1] == "listen-port":
            output = b"51820\n"
        elif args[-1] == "latest-handshakes":
            output = (PUBLIC + "\t0\n").encode()
        else:
            output = b""
        return SimpleNamespace(returncode=0, stdout=output)

    monkeypatch.setattr(helper, "command", command)
    assert helper.operate({"operation": "status"})["revocation_pending"] == 1
    helper.operate({"operation": "control", "action": "reconcile", "confirmed": True})
    assert (helper.WG, "set", "wg0", "peer", PUBLIC, "remove") in calls


def test_status_is_read_only_and_invalid_requests_do_not_change_files(isolated_helper):
    config, state, firewall = isolated_helper
    before = config.read_bytes()
    assert not helper.operate({"operation": "status"})["active"]
    with pytest.raises(helper.HelperError):
        helper.operate({"operation": "control", "action": "stop", "confirmed": False})
    with pytest.raises(helper.HelperError):
        helper.operate({"operation": "add", "name": "test", "public_key": "invalid"})
    with pytest.raises(helper.HelperError):
        helper.operate(
            {"operation": "add", "name": "bad\n[Peer]", "public_key": PUBLIC}
        )
    assert config.read_bytes() == before
    assert not list(state.iterdir())
    assert not firewall["events"]


def test_pause_firewall_covers_host_and_forwarded_traffic(monkeypatch):
    requests = []
    monkeypatch.setattr(helper, "paused", lambda interface: False)
    monkeypatch.setattr(
        helper,
        "command",
        lambda *args, **kwargs: requests.append(kwargs["input_data"].decode()),
    )
    helper.set_firewall("wg0", True)
    rules = requests[0]
    assert 'input iifname "wg0" drop' in rules
    assert 'output oifname "wg0" drop' in rules
    assert 'forward iifname "wg0" drop' in rules
    assert 'forward oifname "wg0" drop' in rules


def test_pause_status_rejects_unexpected_or_other_interface_rules(monkeypatch):
    entries = []
    for chain in ("input", "output", "forward"):
        entries.append({"chain": {"name": chain, "hook": chain, "type": "filter"}})
    for chain, direction in (
        ("input", "iifname"),
        ("output", "oifname"),
        ("forward", "iifname"),
        ("forward", "oifname"),
    ):
        entries.append(
            {
                "rule": {
                    "chain": chain,
                    "expr": [
                        {
                            "match": {
                                "op": "==",
                                "left": {"meta": {"key": direction}},
                                "right": "wg0",
                            }
                        },
                        {"drop": None},
                    ],
                }
            }
        )
    monkeypatch.setattr(
        helper,
        "command",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=json.dumps({"nftables": entries}).encode()
        ),
    )
    assert helper.paused("wg0")
    with pytest.raises(helper.HelperError, match="unexpected"):
        helper.paused("wg1")


def test_invalid_config_and_missing_state_fail_closed(isolated_helper):
    config, state, _ = isolated_helper
    config.write_text(config.read_text() + "SaveConfig = true\n")
    with pytest.raises(helper.HelperError, match="SaveConfig"):
        helper.operate({"operation": "add", "name": "Phone", "public_key": PUBLIC})
    config.write_text(
        "[Interface]\nAddress = 10.77.0.1/24\n" + helper.BEGIN + "\n" + helper.END
    )
    with pytest.raises(helper.HelperError, match="state file is missing"):
        helper.operate({"operation": "restore"})
    assert not list(state.iterdir())


def interaction(request):
    return SimpleNamespace(
        client=SimpleNamespace(owner="1", dman=SimpleNamespace(request=request)),
        user=SimpleNamespace(id=1),
        response=SimpleNamespace(defer=AsyncMock()),
        followup=SimpleNamespace(send=AsyncMock()),
    )


def test_control_requires_confirmation_before_helper():
    daemon = WireGuardDaemon.__new__(WireGuardDaemon)
    daemon._request = AsyncMock()
    assert not asyncio.run(daemon.control("stop", False))["ok"]
    daemon._request.assert_not_awaited()


def test_daemon_sends_only_json_to_fixed_helper(monkeypatch):
    calls = []

    class Process:
        async def communicate(self, payload):
            calls.append(json.loads(payload))
            return b'{"ok":true,"result":{"address":"10.77.0.2"}}', b""

    async def spawn(*args, **kwargs):
        assert args == ("/usr/bin/sudo", "-n", "/usr/local/libexec/cynthia-wireguard")
        return Process()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    daemon = WireGuardDaemon.__new__(WireGuardDaemon)
    assert asyncio.run(daemon.add("Phone", PUBLIC))["ok"]
    assert calls == [{"operation": "add", "name": "Phone", "public_key": PUBLIC}]


def test_status_uses_real_cynthia_host_and_ipc(cynthia_host, cynthia_ipc):
    async def run():
        daemon = WireGuardDaemon.__new__(WireGuardDaemon)
        daemon._request = AsyncMock(
            return_value={
                "ok": True,
                "result": {
                    "interface": "wg0",
                    "active": True,
                    "paused": False,
                    "firewall_paused": False,
                    "unmanaged": 0,
                    "revocation_pending": 0,
                    "config_out_of_sync": False,
                    "server_public_key": PUBLIC,
                    "listen_port": 51820,
                    "peers": [],
                },
            }
        )
        async with cynthia_host({"bot": {"owner": "1"}}) as bot:
            async with cynthia_ipc(bot, {"WireGuardDaemon": daemon.operations}):
                event = SimpleNamespace(
                    client=bot,
                    user=SimpleNamespace(id=1),
                    response=SimpleNamespace(defer=AsyncMock()),
                    followup=SimpleNamespace(send=AsyncMock()),
                )
                await applications.status.callback(event, 1)
                assert (
                    "wg0" in event.followup.send.await_args.kwargs["embed"].description
                )

    asyncio.run(run())


@pytest.mark.parametrize(
    "operation,arguments,payload",
    [
        (
            "add",
            {"name": "Phone", "public_key": PUBLIC},
            {"operation": "add", "name": "Phone", "public_key": PUBLIC},
        ),
        (
            "remove",
            {"name": "Phone", "confirm": True},
            {"operation": "remove", "name": "Phone", "confirmed": True},
        ),
        ("remove", {"name": "Phone", "confirm": False}, None),
    ],
)
def test_peer_commands_use_real_host_ipc(
    cynthia_host, cynthia_ipc, operation, arguments, payload
):
    async def run():
        daemon = WireGuardDaemon.__new__(WireGuardDaemon)
        daemon._request = AsyncMock(
            return_value={"ok": True, "result": {"address": "10.77.0.2"}}
        )
        async with cynthia_host({"bot": {"owner": "1"}}) as bot:
            _, errors = await bot.tree.load_commands()
            assert not errors
            command = bot.tree.get_command("wireguard").get_command(operation)
            async with cynthia_ipc(bot, {"WireGuardDaemon": daemon.operations}):
                event = interaction(None)
                event.client = bot
                await command.callback(event, **arguments)
                if payload is None:
                    daemon._request.assert_not_awaited()
                    assert (
                        "Confirm"
                        in event.followup.send.await_args.kwargs["embed"].description
                    )
                else:
                    daemon._request.assert_awaited_once_with(payload)
                    assert (
                        "Device"
                        in event.followup.send.await_args.kwargs["embed"].description
                    )

    asyncio.run(run())


def test_commands_survive_host_startup_and_reload(cynthia_host):
    async def run():
        async with cynthia_host({"bot": {"owner": "1"}}) as bot:
            await bot.load_cogs()
            for _ in range(2):
                _, errors = await bot.tree.load_commands()
                assert not errors
                group = bot.tree.get_command("wireguard")
                assert group is not None
                assert {command.name for command in group.commands} == {
                    "status",
                    "add",
                    "remove",
                    "control",
                }
                event = interaction(
                    AsyncMock(return_value={"ok": False, "error": "offline"})
                )
                await group.get_command("status").callback(event, 1)
                event.client.dman.request.assert_awaited_once_with(
                    "WireGuardDaemon", "status", timeout=45
                )
                event.user.id = 2
                for command in group.commands:
                    with pytest.raises(Exception, match="bot owner"):
                        await command.checks[0](event)

    asyncio.run(run())


def test_owner_only_and_unavailable_daemon():
    event = interaction(AsyncMock(side_effect=DaemonUnavailable("private detail")))
    asyncio.run(applications.status.callback(event, 1))
    assert (
        "private detail"
        not in event.followup.send.await_args.kwargs["embed"].description
    )
    event.user.id = 2
    for command in applications.wireguard.commands:
        with pytest.raises(Exception, match="bot owner"):
            asyncio.run(command.checks[0](event))
