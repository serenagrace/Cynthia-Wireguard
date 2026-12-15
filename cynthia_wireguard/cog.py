"""Owner-only WireGuard controls."""

import time
from typing import Literal

import discord
from cynthia.utils.auth import is_owner
from cynthia.utils.embeds import error_embed, make_embed
from cynthia.utils.ipc import IPCError
from discord import app_commands
from discord.ext import commands


async def call(interaction, operation, **arguments):
    try:
        return await interaction.client.dman.request(
            "WireGuardDaemon", operation, timeout=45, **arguments
        )
    except (IPCError, TimeoutError):
        return {
            "ok": False,
            "error": "WireGuard is unavailable or the outcome is uncertain. Check status.",
        }


async def respond(interaction, result, text):
    embed = (
        make_embed("WireGuard", text)
        if result.get("ok")
        else error_embed(result.get("error", "Request failed."), title="WireGuard")
    )
    await interaction.followup.send(
        embed=embed, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
    )


class WireGuardCog(commands.Cog):
    wireguard = app_commands.Group(
        name="wireguard", description="Manage the private VPN."
    )

    @wireguard.command(name="status", description="Show interface and device status.")
    @is_owner()
    async def status(
        self, interaction: discord.Interaction, page: app_commands.Range[int, 1, 25] = 1
    ):
        await interaction.response.defer(thinking=True, ephemeral=True)
        result = await call(interaction, "status")
        if not result.get("ok"):
            return await respond(interaction, result, "")
        status = result["result"]
        peers = status["peers"]
        lines = [
            f"Interface: {status['interface']}",
            f"Service: {'running' if status['active'] else 'stopped'}",
            f"Paused: {'yes' if status['paused'] else 'no'}",
        ]
        if status["server_public_key"]:
            lines.append(f"Server public key: `{status['server_public_key']}`")
            lines.append(f"UDP listen port: {status['listen_port']}")
        if status["paused"] != status["firewall_paused"]:
            lines.append(
                "Warning: pause state differs from the firewall. Reconcile before relying on it."
            )
        lines.append(
            f"Devices: {len(peers)}. Handshakes do not guarantee connectivity."
        )
        if status["unmanaged"]:
            lines.append(
                f"Unmanaged peers: {status['unmanaged']}. Cynthia cannot remove them."
            )
        if status["revocation_pending"]:
            lines.append(
                "Warning: a revoked peer is still active. Run the reconcile action."
            )
        if status["config_out_of_sync"]:
            lines.append(
                "Warning: saved peers differ from the WireGuard file. Run the reconcile action."
            )
        for peer in peers[(page - 1) * 10 : page * 10]:
            stamp = peer["last_handshake"]
            last = f"<t:{stamp}:R>" if stamp and stamp <= int(time.time()) else "never"
            lines.append(f"{peer['name']} — {peer['address']} — last handshake {last}")
        if len(peers) > 10:
            lines.append(f"Page {page}; {max(1, (len(peers) + 9) // 10)} total.")
        await respond(interaction, result, "\n".join(lines))

    @wireguard.command(name="add", description="Add a device using its public key.")
    @is_owner()
    async def add(
        self,
        interaction: discord.Interaction,
        name: app_commands.Range[str, 1, 64],
        public_key: str,
    ):
        await interaction.response.defer(thinking=True, ephemeral=True)
        result = await call(interaction, "add", name=name, public_key=public_key)
        address = result.get("result", {}).get("address")
        await respond(interaction, result, f"Device added. VPN address: {address}/32.")

    @wireguard.command(name="remove", description="Remove a managed device.")
    @is_owner()
    async def remove(
        self,
        interaction: discord.Interaction,
        name: app_commands.Range[str, 1, 64],
        confirm: bool,
    ):
        await interaction.response.defer(thinking=True, ephemeral=True)
        result = await call(interaction, "remove", name=name, confirmed=confirm)
        await respond(interaction, result, "Device removed.")

    @wireguard.command(
        name="control", description="Start, stop, pause, resume, or restart WireGuard."
    )
    @is_owner()
    async def control(
        self,
        interaction: discord.Interaction,
        action: Literal["start", "stop", "pause", "resume", "restart", "reconcile"],
        confirm: bool,
    ):
        await interaction.response.defer(thinking=True, ephemeral=True)
        result = await call(interaction, "control", action=action, confirmed=confirm)
        await respond(interaction, result, f"WireGuard action completed: {action}.")


async def setup(bot):
    await bot.add_cog(WireGuardCog())
