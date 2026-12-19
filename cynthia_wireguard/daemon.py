"""Cynthia IPC bridge to the separately installed privileged helper."""

import asyncio
import json

from cynthia.daemons.service import ServiceDaemon

HELPER = "/usr/local/libexec/cynthia-wireguard"


class WireGuardDaemon(ServiceDaemon):
    @property
    def operations(self):
        return {
            "status": self.status,
            "add": self.add,
            "remove": self.remove,
            "control": self.control,
        }

    async def _request(self, payload):
        try:
            process = await asyncio.create_subprocess_exec(
                "/usr/bin/sudo",
                "-n",
                HELPER,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except OSError:
            return {"ok": False, "error": "WireGuard helper is unavailable."}
        try:
            output, _ = await asyncio.wait_for(
                process.communicate(json.dumps(payload).encode()), timeout=40
            )
        except TimeoutError:
            process.kill()
            await process.wait()
            return {
                "ok": False,
                "error": "Helper timed out; the outcome may be uncertain. Check status.",
            }
        try:
            result = json.loads(output)
            if not isinstance(result, dict) or type(result.get("ok")) is not bool:
                raise ValueError
            if len(output) > 131072:
                raise ValueError
            if not result["ok"] and payload["operation"] != "status":
                result["error"] = (
                    result.get("error", "Request failed.")
                    + " Check status; the outcome may be uncertain."
                )
            return result
        except (ValueError, UnicodeError):
            return {
                "ok": False,
                "error": "WireGuard helper failed or returned an invalid response.",
            }

    async def status(self):
        return await self._request({"operation": "status"})

    async def add(self, device_name, public_key):
        return await self._request(
            {"operation": "add", "name": device_name, "public_key": public_key}
        )

    async def remove(self, device_name, confirmed=False):
        if confirmed is not True:
            return {"ok": False, "error": "Confirm device removal."}
        return await self._request(
            {"operation": "remove", "name": device_name, "confirmed": True}
        )

    async def control(self, action, confirmed=False):
        if (
            action not in {"pause", "resume", "start", "stop", "restart", "reconcile"}
            or confirmed is not True
        ):
            return {"ok": False, "error": "Confirm a valid WireGuard action."}
        return await self._request(
            {"operation": "control", "action": action, "confirmed": True}
        )
