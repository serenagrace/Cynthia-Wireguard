# Cynthia WireGuard

Owner-only controls for one self-hosted WireGuard interface. The plugin reports
service state and recent handshakes, adds and removes managed peers, and starts,
stops, restarts, pauses, or resumes the interface. A handshake is not proof that
a device is currently connected.

**This is not installed or configured automatically.** It has not been tested
against a live network. Review the helper and deployment procedure before using
it for remote access. The restore service and firewall configuration are
required for pause to survive reboot.

After a tested stable release is published, add this plugin to Cynthia's
`plugins.toml`:

```toml
[[plugins]]
name = "wireguard"
repository = "serenagrace/Cynthia-Wireguard"
```

The host selects stable release tags. Restarting Cynthia loads the plugin but
does not install the privileged helper or configure networking.

## Security model

The Cynthia process is unprivileged. It invokes a separately installed,
root-owned helper through narrowly scoped sudo. The helper accepts only
validated operations for one administrator-configured interface. It never
returns the server private key, preshared keys, or the WireGuard configuration.
Only give Cynthia device **public** keys. Generate and retain each device's
private key on that device; never send it through Discord or store it in Git.

Pause uses a dedicated nftables table, `inet cynthia_wireguard`, to drop
incoming, outgoing, and forwarded tunnel traffic while the interface remains
up. Resume removes that table. Do not use this table for other rules. Stopping
or restarting WireGuard can disconnect remote sessions. Access through Discord
depends on the host retaining its separate internet connection.

The helper owns only the block between its markers in the interface's
`wg-quick` configuration. It does not manage existing unmarked peers. It
allocates a `/32` from the configured private IPv4 subnet, avoiding the server,
managed peers, and addresses in unmanaged configuration or active peers.
Do not modify the managed block, the private state file, or reuse a revoked
managed public key for an unmanaged peer. The status command reports unmanaged
peer counts but cannot remove them. If a helper operation fails or times out,
its outcome may be uncertain; check status before retrying.

## Host preparation

These are administrator-controlled deployment steps, not development tests.
They change the host and require approval. Complete and test them locally before
relying on remote access.

For a new installation, an interactive setup script can perform steps 1–5:

```bash
sudo ./bin/setup_wireguard.sh
```

Run it only from a trusted checkout: it runs repository code as root. On Arch
Linux it offers to install missing WireGuard tools, nftables, and sudo via
`pacman`. Other distributions must install the prerequisites manually. The
script prompts for the interface, private subnet, server address, UDP port,
and unprivileged Cynthia account. It checks local routes for subnet conflicts,
generates the server key pair, validates the sudo rule, and enables the restore
unit. The private key remains in the root-only interface configuration; the
public key is printed and saved in `/etc/wireguard/<interface>.pub`.

The script refuses to overwrite existing setup files. If setup is interrupted,
review its output and any created files before retrying. It does not configure
or start Cynthia, start WireGuard, open ports, enable forwarding, alter routing,
or configure DNS or HTTPS. Check remote networks for subnet overlap too; local
route checks cannot detect them. The steps below remain available for manual
installation.

1. Install WireGuard, `wg-quick`, nftables, sudo, and systemd. Create an
   administrator-owned `/etc/wireguard/wg0.conf` using your normal secure
   procedure. Set an `Address` such as `10.77.0.1/24`; choose a private subnet
   that does not overlap your home, remote, or existing VPN networks. Do not
   enable `SaveConfig`. The file and `/etc/wireguard` must be root-owned and
   inaccessible to other users. Configure server keys outside this repository.
2. Create root-owned mode `0600` `/etc/cynthia-wireguard.json`. It contains no
   keys. Its subnet and server address must exactly match `Address` in the
   interface configuration:

   ```json
   {"interface":"wg0","subnet":"10.77.0.0/24","server_address":"10.77.0.1"}
   ```

3. Create root-owned mode `0700` `/var/lib/cynthia-wireguard`. Install
   `cynthia_wireguard/privileged.py` as root-owned mode `0755`
   `/usr/local/libexec/cynthia-wireguard`. Its parent directories must not be
   writable by the Cynthia account. Install the helper as a standalone file;
   never run it from the writable plugin checkout or import plugin code as root.
4. With `visudo`, grant the Cynthia service account permission to run **only**
   `/usr/local/libexec/cynthia-wireguard` as root with **no arguments** and
   `NOPASSWD`. In sudoers, the final `""` restricts the command to no arguments.
   Substitute the actual local service account for `cynthia`:

   ```sudoers
   cynthia ALL=(root) NOPASSWD: /usr/local/libexec/cynthia-wireguard ""
   ```

5. Install `cynthia_wireguard/cynthia-wireguard-restore.service` under
   `/etc/systemd/system/`, owned by root and not writable by Cynthia. Its unit
   currently targets `wg0`; change all `wg-quick@wg0.service` references if
   using a different interface. Reload systemd and enable this restore unit.
   Its `RequiredBy` and ordering make it run before the WireGuard unit, restoring
   peer configuration and any pause firewall. Start WireGuard through its
   systemd unit, not by calling `wg-quick` directly; direct calls bypass the
   restore dependency.
6. Configure routing, firewall rules, UDP forwarding, private DNS, and HTTPS
   separately for your network. WireGuard alone does not provide those. Test
   pause, resume, removal, restart, and reboot from a local console before
   remote use. Keep an independent recovery route.

The host also needs WireGuard kernel support and `iproute2`. The helper expects
`/usr/bin/wg`, `/usr/bin/systemctl`, `/usr/sbin/nft`, and `/usr/bin/sudo`.
Adjust the root-owned helper and plugin if your distribution uses other paths.
The plugin does not install or activate the service, open a firewall, issue
certificates, or modify DNS.

## Commands

- `/wireguard status [page]`: state, managed devices, and last handshake.
- `/wireguard add name public_key`: add a device and show its allocated VPN IP.
- `/wireguard remove name confirm`: revoke a managed peer.
- `/wireguard control action confirm`: `start`, `stop`, `restart`, `pause`, or
  `resume`. `reconcile` reapplies the saved state after an interrupted operation.
  Confirmation is required.

Each device needs its own locally generated private key, the server public key,
server endpoint, assigned address, and appropriate client routes. Distribute
client configuration securely without sending private keys through Discord.
An authenticated device still needs Canalave's HTTPS and portal authentication.

## Development

Use Python 3.11 in this repository's `env/`; install a compatible published
Cynthia release and `.[dev]`. Install the configured pre-commit and pre-push
hooks. Run `bin/black.sh`, `python -m cynthia.plugin_conformance .`, and
`python -m pytest -m "not discord_live" -q`. Tests mock all system operations;
they never modify the live interface or firewall.
