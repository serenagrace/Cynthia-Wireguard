# Cynthia WireGuard

Owner-only status, managed peers, and start/stop/pause controls for one
self-hosted WireGuard interface. Live-network behavior is not yet verified.

## Getting started

Use Python 3.11 and compatible Cynthia 2.x. The Cynthia account must be
unprivileged; a separately installed root-owned helper performs network changes.

From a trusted checkout, review and run the administrator setup:

```bash
sudo ./bin/setup_wireguard.sh
```

Install WireGuard, nftables, sudo, systemd, and iproute2 first on distributions
without automatic prerequisite setup. The script configures the helper, narrow
sudo rule, and restore unit; it does not start WireGuard or configure routing,
ports, DNS, or HTTPS. Test locally and keep an independent recovery route.

Merge into Cynthia's `plugins.toml` and restart:

```toml
[[plugins]]
name = "wireguard"
repository = "serenagrace/Cynthia-Wireguard"
```

## FAQ

**What do I send to Discord?** Device public keys only. Private keys stay on
their devices; the helper never returns server keys or configuration.

**Does pause survive reboot?** Only with the restore unit and firewall setup.
Start through the `wg-quick@<interface>` systemd unit, not direct `wg-quick`.
Reserve `inet cynthia_wireguard` for the helper.

**Can controls disconnect me?** Yes. Recent handshakes are not proof of current
connectivity. After an uncertain failure, inspect status before retrying.

The helper owns only marked peers; preserve unmanaged configuration and private
state. See [deployment and controls](https://serenegrace.io/docs/cynthia/plugins/cynthia-wireguard/).
