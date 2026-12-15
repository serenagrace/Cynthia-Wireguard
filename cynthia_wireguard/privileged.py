#!/usr/bin/python3 -I
"""Root-owned WireGuard helper. This file must be installed outside the plugin cache."""

import base64
import binascii
import fcntl
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SETTINGS = Path("/etc/cynthia-wireguard.json")
STATE_DIR = Path("/var/lib/cynthia-wireguard")
LOCK = Path("/run/lock/cynthia-wireguard.lock")
WIREGUARD_DIR = Path("/etc/wireguard")
WG = "/usr/bin/wg"
SYSTEMCTL = "/usr/bin/systemctl"
NFT = "/usr/sbin/nft"
BEGIN = "# BEGIN CYNTHIA WIREGUARD PEERS"
END = "# END CYNTHIA WIREGUARD PEERS"
TABLE = "cynthia_wireguard"


class HelperError(Exception):
    pass


def fail(message):
    raise HelperError(message)


def read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            fail("A required root-owned configuration file has unsafe permissions.")
        data = file.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            fail("A configuration file is too large.")
        return data


def atomic_write(path, data):
    fd, temporary = tempfile.mkstemp(prefix=".cynthia-wireguard-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def command(*args, input_data=None, check=True):
    result = subprocess.run(
        args,
        input=input_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=30,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
    )
    if check and result.returncode:
        fail("A WireGuard system operation failed. Check the host configuration.")
    return result


def key(value):
    if not isinstance(value, str) or len(value) != 44:
        fail("Invalid WireGuard public key.")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        fail("Invalid WireGuard public key.")
    if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != value:
        fail("Invalid WireGuard public key.")
    return value


def load_settings():
    settings = json.loads(read_private(SETTINGS))
    if not isinstance(settings, dict) or set(settings) != {
        "interface",
        "subnet",
        "server_address",
    }:
        fail("Invalid WireGuard helper settings.")
    interface = settings["interface"]
    if not isinstance(interface, str) or not re.fullmatch(
        r"[A-Za-z0-9_.-]{1,15}", interface
    ):
        fail("Invalid WireGuard interface.")
    try:
        network = ipaddress.ip_network(settings["subnet"], strict=True)
        address = ipaddress.ip_address(settings["server_address"])
    except (ValueError, TypeError):
        fail("Invalid WireGuard subnet or server address.")
    private = tuple(
        ipaddress.ip_network(n)
        for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )
    if (
        network.version != 4
        or not any(network.subnet_of(parent) for parent in private)
        or not 20 <= network.prefixlen <= 30
        or address not in network
        or address in (network.network_address, network.broadcast_address)
    ):
        fail(
            "Choose a private IPv4 subnet of /20 through /30 and a server address within it."
        )
    return interface, network, address


def private_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        fail("The WireGuard state directory must be root-owned and private.")


def load_state():
    private_directory(STATE_DIR)
    path = STATE_DIR / "state.json"
    if not path.exists():
        return {"paused": False, "peers": [], "revoked": []}
    state = json.loads(read_private(path))
    if not isinstance(state, dict) or set(state) != {"paused", "peers", "revoked"}:
        fail("Invalid WireGuard state.")
    if (
        type(state["paused"]) is not bool
        or not isinstance(state["peers"], list)
        or not isinstance(state["revoked"], list)
    ):
        fail("Invalid WireGuard state.")
    if len(state["peers"]) > 250 or len(state["revoked"]) > 1000:
        fail("WireGuard peer limit reached.")
    names, keys, addresses = set(), set(), set()
    for peer in state["peers"]:
        if not isinstance(peer, dict) or set(peer) != {"name", "public_key", "address"}:
            fail("Invalid WireGuard peer state.")
        name = peer_name(peer["name"])
        public = key(peer["public_key"])
        try:
            address = ipaddress.ip_address(peer["address"])
        except ValueError:
            fail("Invalid WireGuard peer state.")
        if name.casefold() in names or public in keys or str(address) in addresses:
            fail("Duplicate WireGuard peer state.")
        names.add(name.casefold())
        keys.add(public)
        addresses.add(str(address))
    for public in state["revoked"]:
        key(public)
        if public in keys:
            fail("Invalid WireGuard revocation state.")
    return state


def peer_name(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}", value
    ):
        fail(
            "Device names must use letters, numbers, spaces, dots, underscores or hyphens."
        )
    return value.strip()


def save_state(state):
    atomic_write(
        STATE_DIR / "state.json", (json.dumps(state, sort_keys=True) + "\n").encode()
    )


def split_config(content):
    if re.search(r"(?im)^\s*SaveConfig\s*=\s*true\s*(?:#.*)?$", content):
        fail("Disable wg-quick SaveConfig before using Cynthia peer management.")
    starts, ends = content.count(BEGIN), content.count(END)
    if starts != ends or starts > 1:
        fail("Invalid managed peer block in WireGuard configuration.")
    if not starts:
        return content.rstrip() + "\n", ""
    head, tail = content.split(BEGIN, 1)
    _, tail = tail.split(END, 1)
    return head.rstrip() + "\n", tail.lstrip("\n")


def unmanaged_ranges(content):
    ranges = []
    for line in content.splitlines():
        match = re.match(r"(?i)^\s*AllowedIPs\s*=\s*([^#]+)", line)
        if match:
            try:
                ranges.extend(
                    ipaddress.ip_network(value.strip(), strict=False)
                    for value in match.group(1).split(",")
                )
            except ValueError:
                fail("Invalid unmanaged AllowedIPs in WireGuard configuration.")
    return ranges


def validate_interface_address(content, subnet, server):
    section = None
    addresses = []
    for line in content.splitlines():
        text = line.split("#", 1)[0].strip()
        if text.startswith("[") and text.endswith("]"):
            section = text[1:-1].strip().lower()
        elif section == "interface" and re.match(r"(?i)^address\s*=", text):
            try:
                addresses.extend(
                    ipaddress.ip_interface(value.strip())
                    for value in text.split("=", 1)[1].split(",")
                )
            except ValueError:
                fail("Invalid interface Address in WireGuard configuration.")
    if not any(
        address.ip == server and address.network == subnet for address in addresses
    ):
        fail(
            "WireGuard interface Address must match the configured subnet and server address."
        )


def render_config(original, peers):
    head, tail = split_config(original)
    block = [BEGIN]
    for peer in peers:
        block.extend(
            (
                "",
                f"# Device: {peer['name']}",
                "[Peer]",
                f"PublicKey = {peer['public_key']}",
                f"AllowedIPs = {peer['address']}/32",
            )
        )
    block.append(END)
    return head + "\n".join(block) + "\n" + tail


def write_config(path, original, peers):
    if read_private(path).decode("utf-8") != original:
        fail("WireGuard configuration changed concurrently; check status and retry.")
    atomic_write(path, render_config(original, peers).encode())


def interface_active(interface):
    return (
        command(
            SYSTEMCTL,
            "is-active",
            "--quiet",
            f"wg-quick@{interface}.service",
            check=False,
        ).returncode
        == 0
    )


def paused(interface):
    result = command(NFT, "-j", "list", "table", "inet", TABLE, check=False)
    if result.returncode:
        tables = command(NFT, "-j", "list", "tables", "inet")
        for entry in json.loads(tables.stdout)["nftables"]:
            table = entry.get("table", {})
            if table.get("family") == "inet" and table.get("name") == TABLE:
                fail("The WireGuard pause firewall could not be inspected.")
        return False
    chains, rules = set(), []
    for entry in json.loads(result.stdout)["nftables"]:
        chain = entry.get("chain")
        if (
            chain
            and chain.get("name") == chain.get("hook")
            and chain.get("type") == "filter"
        ):
            chains.add(chain["name"])
        rule = entry.get("rule")
        if not rule:
            continue
        if rule.get("chain") not in {"input", "output", "forward"}:
            continue
        expr = rule.get("expr", [])
        if len(expr) != 2 or set(expr[0]) != {"match"} or set(expr[1]) != {"drop"}:
            fail("The WireGuard pause firewall has an unexpected configuration.")
        match = expr[0]["match"]
        if match.get("op") != "==" or match.get("right") != interface:
            fail("The WireGuard pause firewall has an unexpected configuration.")
        direction = match.get("left", {}).get("meta", {}).get("key")
        rules.append((rule.get("chain"), direction))
    expected = {
        ("input", "iifname"),
        ("output", "oifname"),
        ("forward", "iifname"),
        ("forward", "oifname"),
    }
    if (
        not {"input", "output", "forward"} <= chains
        or len(rules) != 4
        or set(rules) != expected
    ):
        fail("The WireGuard pause firewall has an unexpected configuration.")
    return True


def set_firewall(interface, enabled):
    active = paused(interface)
    if active == enabled:
        return
    if not enabled:
        command(NFT, "delete", "table", "inet", TABLE)
        return
    rules = (
        f"add table inet {TABLE}\n"
        f"add chain inet {TABLE} input {{ type filter hook input priority -100; policy accept; }}\n"
        f"add chain inet {TABLE} output {{ type filter hook output priority -100; policy accept; }}\n"
        f"add chain inet {TABLE} forward {{ type filter hook forward priority -100; policy accept; }}\n"
        f'add rule inet {TABLE} input iifname "{interface}" drop\n'
        f'add rule inet {TABLE} output oifname "{interface}" drop\n'
        f'add rule inet {TABLE} forward iifname "{interface}" drop\n'
        f'add rule inet {TABLE} forward oifname "{interface}" drop\n'
    )
    command(NFT, "-f", "-", input_data=rules.encode())


def reconcile(interface, config_path, state, subnet, server):
    content = read_private(config_path).decode("utf-8")
    validate_interface_address(content, subnet, server)
    write_config(config_path, content, state["peers"])
    if state["paused"]:
        set_firewall(interface, True)
    if interface_active(interface):
        for public in state["revoked"]:
            command(WG, "set", interface, "peer", public, "remove")
        for peer in state["peers"]:
            command(
                WG,
                "set",
                interface,
                "peer",
                peer["public_key"],
                "allowed-ips",
                f"{peer['address']}/32",
            )


def operate(request):
    if not isinstance(request, dict) or not isinstance(request.get("operation"), str):
        fail("Invalid request.")
    interface, subnet, server = load_settings()
    private_directory(WIREGUARD_DIR)
    config_path = WIREGUARD_DIR / f"{interface}.conf"
    state = load_state()
    for peer in state["peers"]:
        address = ipaddress.ip_address(peer["address"])
        if address not in subnet or address in (
            server,
            subnet.network_address,
            subnet.broadcast_address,
        ):
            fail("Stored peers do not match the configured subnet.")
    operation = request["operation"]
    allowed = {
        "status": {"operation"},
        "add": {"operation", "name", "public_key"},
        "remove": {"operation", "name", "confirmed"},
        "control": {"operation", "action", "confirmed"},
        "restore": {"operation"},
    }
    if operation not in allowed or set(request) != allowed[operation]:
        fail("Invalid request.")
    if operation == "status":
        content = read_private(config_path).decode("utf-8")
        validate_interface_address(content, subnet, server)
        if not (STATE_DIR / "state.json").exists() and BEGIN in content:
            fail("Managed peers exist but their state file is missing.")
        active = interface_active(interface)
        handshakes = {}
        server_public_key = None
        listen_port = None
        if active:
            server_public_key = key(
                command(WG, "show", interface, "public-key")
                .stdout.decode("ascii")
                .strip()
            )
            listen_port = int(
                command(WG, "show", interface, "listen-port")
                .stdout.decode("ascii")
                .strip()
            )
            if not 0 <= listen_port <= 65535:
                fail("Invalid WireGuard listen port.")
            result = command(WG, "show", interface, "latest-handshakes")
            for line in result.stdout.decode("ascii").splitlines():
                public, timestamp = line.split()
                handshakes[public] = int(timestamp)
        managed = {peer["public_key"] for peer in state["peers"]}
        return {
            "interface": interface,
            "active": active,
            "paused": state["paused"],
            "firewall_paused": paused(interface),
            "unmanaged": sum(public not in managed for public in handshakes),
            "revocation_pending": sum(
                public in handshakes for public in state["revoked"]
            ),
            "config_out_of_sync": content != render_config(content, state["peers"]),
            "server_public_key": server_public_key,
            "listen_port": listen_port,
            "peers": [
                {**peer, "last_handshake": handshakes.get(peer["public_key"], 0)}
                for peer in state["peers"]
            ],
        }
    content = read_private(config_path).decode("utf-8")
    validate_interface_address(content, subnet, server)
    head, tail = split_config(content)
    missing_state = not (STATE_DIR / "state.json").exists()
    if missing_state and BEGIN in content:
        fail("Managed peers exist but their state file is missing.")
    if operation == "restore":
        if missing_state:
            save_state(state)
        reconcile(interface, config_path, state, subnet, server)
        return {"restored": True}
    if operation == "add":
        name, public = peer_name(request["name"]), key(request["public_key"])
        if any(
            peer["name"].casefold() == name.casefold() or peer["public_key"] == public
            for peer in state["peers"]
        ):
            fail("The device name or public key already exists.")
        if public in head or public in tail:
            fail("That public key is already configured outside Cynthia.")
        reserved = unmanaged_ranges(head + tail)
        if interface_active(interface):
            output = command(WG, "show", interface, "allowed-ips").stdout.decode(
                "ascii"
            )
            for line in output.splitlines():
                fields = line.split()
                if fields and fields[0] == public:
                    fail("That public key is already active outside Cynthia.")
                if len(fields) > 1 and fields[1] != "(none)":
                    try:
                        reserved.extend(
                            ipaddress.ip_network(value.strip(), strict=False)
                            for value in " ".join(fields[1:]).split(",")
                        )
                    except ValueError:
                        fail("Invalid active WireGuard AllowedIPs.")
        used = {peer["address"] for peer in state["peers"]}
        address = next(
            (
                str(candidate)
                for candidate in subnet.hosts()
                if candidate != server
                and str(candidate) not in used
                and not any(
                    candidate.version == block.version and candidate in block
                    for block in reserved
                )
            ),
            None,
        )
        if address is None:
            fail("No free VPN address is available.")
        state["revoked"] = [old for old in state["revoked"] if old != public]
        state["peers"].append({"name": name, "public_key": public, "address": address})
    elif operation == "remove":
        if request["confirmed"] is not True:
            fail("Confirm device removal.")
        name = peer_name(request["name"])
        peer = next(
            (p for p in state["peers"] if p["name"].casefold() == name.casefold()), None
        )
        if not peer:
            fail("Device not found.")
        state["peers"].remove(peer)
        if peer["public_key"] not in state["revoked"]:
            if len(state["revoked"]) >= 1000:
                fail("The WireGuard revocation list is full.")
            state["revoked"].append(peer["public_key"])
    elif operation == "control":
        action = request["action"]
        if (
            action not in {"pause", "resume", "start", "stop", "restart", "reconcile"}
            or request["confirmed"] is not True
        ):
            fail("Confirm a valid WireGuard action.")
        if action in {"pause", "resume"}:
            if action == "pause":
                set_firewall(interface, True)
            state["paused"] = action == "pause"
        else:
            if action in {"start", "restart", "reconcile"}:
                if missing_state:
                    save_state(state)
                reconcile(interface, config_path, state, subnet, server)
            if action != "reconcile":
                command(SYSTEMCTL, action, f"wg-quick@{interface}.service")
            return {"action": action}
    save_state(state)
    if operation == "control" and request["action"] == "resume":
        set_firewall(interface, False)
    reconcile(interface, config_path, state, subnet, server)
    return {"action": operation, "address": address if operation == "add" else None}


def main():
    if os.geteuid() != 0:
        fail("This helper must run as root.")
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] != "--restore"):
        fail("Invalid helper invocation.")
    if len(sys.argv) == 2:
        request = {"operation": "restore"}
    else:
        data = sys.stdin.buffer.read(8193)
        if len(data) > 8192:
            fail("Request is too large.")
        request = json.loads(data)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return operate(request)


if __name__ == "__main__":
    try:
        print(json.dumps({"ok": True, "result": main()}))
    except Exception as error:
        message = (
            str(error) if isinstance(error, HelperError) else "WireGuard helper failed."
        )
        print(json.dumps({"ok": False, "error": message}))
        sys.exit(1)
