#!/usr/bin/python3 -I
"""Interactive, first-time server setup. Run only from a trusted checkout."""

import argparse
import base64
import binascii
import ipaddress
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
WIREGUARD_DIR = Path("/etc/wireguard")
SETTINGS = Path("/etc/cynthia-wireguard.json")
STATE_DIR = Path("/var/lib/cynthia-wireguard")
HELPER = Path("/usr/local/libexec/cynthia-wireguard")
SUDOERS = Path("/etc/sudoers.d/cynthia-wireguard")
UNIT = Path("/etc/systemd/system/cynthia-wireguard-restore.service")
WG = "/usr/bin/wg"
SYSTEMCTL = "/usr/bin/systemctl"
VISUDO = "/usr/bin/visudo"
IP = "/usr/bin/ip"
REQUIRED = (
    WG,
    "/usr/bin/wg-quick",
    "/usr/sbin/nft",
    "/usr/bin/sudo",
    VISUDO,
    SYSTEMCTL,
    IP,
)


class SetupError(Exception):
    pass


def ask(label, default=None):
    suffix = f" [{default}]" if default else ""
    answer = input(f"{label}{suffix}: ").strip()
    return answer or default or ""


def settings(interface, subnet, server, port, user):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", interface):
        raise SetupError("Invalid interface name.")
    try:
        network = ipaddress.ip_network(subnet, strict=True)
        address = ipaddress.ip_address(server)
        listen = int(port)
    except ValueError as error:
        raise SetupError("Invalid subnet, server address, or port.") from error
    private = tuple(
        ipaddress.ip_network(value)
        for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )
    if (
        network.version != 4
        or not any(network.subnet_of(parent) for parent in private)
        or not 20 <= network.prefixlen <= 30
        or address.version != 4
        or address not in network
        or address in (network.network_address, network.broadcast_address)
        or not 1 <= listen <= 65535
    ):
        raise SetupError("Choose a private IPv4 /20–/30, usable server IP, and port.")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*\$?", user):
        raise SetupError("Invalid Cynthia service account name.")
    try:
        account = pwd.getpwnam(user)
    except KeyError as error:
        raise SetupError("Cynthia service account does not exist.") from error
    if account.pw_uid == 0:
        raise SetupError("Cynthia must run as an unprivileged account.")
    return interface, network, address, listen, user


def run(*args, input_data=None):
    try:
        return subprocess.run(
            args,
            input=input_data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=60,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise SetupError(f"Command failed: {args[0]}") from error


def install_requirements():
    missing = [path for path in REQUIRED if not os.access(path, os.X_OK)]
    if missing:
        if not Path("/usr/bin/pacman").is_file():
            raise SetupError(
                "Install WireGuard tools, nftables, sudo, systemd, and iproute2; "
                "automatic installation currently supports Arch Linux only."
            )
        print("Installing missing prerequisites with pacman.")
        try:
            subprocess.run(
                [
                    "/usr/bin/pacman",
                    "-S",
                    "--needed",
                    "wireguard-tools",
                    "nftables",
                    "sudo",
                ],
                check=True,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise SetupError("Package installation failed or was cancelled.") from error
        missing = [path for path in REQUIRED if not os.access(path, os.X_OK)]
    if missing:
        raise SetupError("Required executables are missing at: " + ", ".join(missing))


def check_network(network):
    try:
        routes = json.loads(run(IP, "-j", "route", "show", "table", "all"))
        addresses = json.loads(run(IP, "-j", "address", "show"))
        existing = []
        for route in routes:
            destination = route.get("dst", "default")
            if destination != "default":
                existing.append(ipaddress.ip_network(destination, strict=False))
        for interface in addresses:
            for entry in interface.get("addr_info", []):
                existing.append(
                    ipaddress.ip_interface(
                        f"{entry['local']}/{entry['prefixlen']}"
                    ).network
                )
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise SetupError(
            "Could not verify local network routes and addresses."
        ) from error
    if any(
        current.version == network.version and current.overlaps(network)
        for current in existing
    ):
        raise SetupError("VPN subnet overlaps an existing local route or address.")


def secure_directory(path, mode, private=False):
    current = Path("/")
    for part in path.parts[1:]:
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            current.mkdir(mode=mode)
            info = current.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
            or (current == path and private and info.st_mode & 0o077)
        ):
            raise SetupError(f"Unsafe ownership or permissions on {current}.")


def write_new(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as file:
        os.fchmod(file.fileno(), mode)
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def write_sudoers(user):
    line = f'{user} ALL=(root) NOPASSWD: {HELPER} ""\n'.encode()
    fd, temporary = tempfile.mkstemp(prefix=".cynthia-wireguard-", dir=SUDOERS.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            os.fchmod(file.fileno(), 0o440)
            file.write(line)
            file.flush()
            os.fsync(file.fileno())
        run(VISUDO, "-c", "-f", temporary)
        os.link(temporary, SUDOERS, follow_symlinks=False)
    finally:
        os.unlink(temporary)


def wireguard_key(data):
    try:
        value = data.strip()
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as error:
        raise SetupError("WireGuard returned an invalid key.") from error
    if len(decoded) != 32 or base64.b64encode(decoded) != value:
        raise SetupError("WireGuard returned an invalid key.")
    return value


def setup(values):
    interface, subnet, server, port, user = values
    config = WIREGUARD_DIR / f"{interface}.conf"
    public_file = WIREGUARD_DIR / f"{interface}.pub"
    targets = (config, public_file, SETTINGS, STATE_DIR, HELPER, SUDOERS, UNIT)
    existing = [str(path) for path in targets if os.path.lexists(path)]
    if existing:
        raise SetupError(
            "Existing setup files require manual review: " + ", ".join(existing)
        )
    install_requirements()
    check_network(subnet)
    for directory, mode, private in (
        (WIREGUARD_DIR, 0o700, True),
        (STATE_DIR.parent, 0o755, False),
        (HELPER.parent, 0o755, False),
        (SUDOERS.parent, 0o755, False),
        (UNIT.parent, 0o755, False),
        (SETTINGS.parent, 0o755, False),
    ):
        secure_directory(directory, mode, private)
    STATE_DIR.mkdir(mode=0o700)
    private = wireguard_key(run(WG, "genkey"))
    public = wireguard_key(run(WG, "pubkey", input_data=private + b"\n"))
    write_new(
        config,
        b"[Interface]\nAddress = "
        + f"{server}/{subnet.prefixlen}\nListenPort = {port}\nPrivateKey = ".encode()
        + private
        + b"\n",
        0o600,
    )
    write_new(public_file, public + b"\n", 0o600)
    write_new(
        SETTINGS,
        (
            json.dumps(
                {
                    "interface": interface,
                    "subnet": str(subnet),
                    "server_address": str(server),
                }
            )
            + "\n"
        ).encode(),
        0o600,
    )
    write_new(HELPER, (SOURCE / "privileged.py").read_bytes(), 0o755)
    template = (SOURCE / "cynthia-wireguard-restore.service").read_text()
    unit = template.replace("wg-quick@wg0.service", f"wg-quick@{interface}.service")
    write_new(UNIT, unit.encode(), 0o644)
    write_sudoers(user)
    run(SYSTEMCTL, "daemon-reload")
    run(SYSTEMCTL, "enable", "cynthia-wireguard-restore.service")
    print(f"Server public key: {public.decode('ascii')}")
    print(f"Public key is also stored at {public_file}.")
    print(
        "WireGuard was not started. Firewall, routing, DNS, and HTTPS were not changed."
    )
    print("Review the configuration and test locally before starting the service.")


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    if os.geteuid() != 0:
        raise SetupError("Run as root using sudo from a trusted checkout.")
    if not Path("/run/systemd/system").is_dir():
        raise SetupError("A running systemd host is required.")
    print("First-time WireGuard server setup. Existing files are never overwritten.")
    values = settings(
        ask("Interface", "wg0"),
        ask("Private VPN subnet (check remote networks too)", "10.77.0.0/24"),
        ask("Server VPN address", "10.77.0.1"),
        ask("UDP listen port", "51820"),
        ask("Unprivileged Cynthia service account"),
    )
    print(
        "This installs packages if needed, creates root-owned server configuration, "
        "installs the helper and sudo rule, and enables the restore unit."
    )
    print("It will not start WireGuard or change firewall, routing, DNS, or HTTPS.")
    if ask("Type yes to continue").lower() != "yes":
        print("Cancelled; no changes made.")
        return
    setup(values)


if __name__ == "__main__":
    try:
        main()
    except (SetupError, OSError, EOFError, KeyboardInterrupt) as error:
        print(f"Setup stopped: {error}", file=sys.stderr)
        print(
            "Review any files created before retrying; existing files are not overwritten.",
            file=sys.stderr,
        )
        sys.exit(1)
