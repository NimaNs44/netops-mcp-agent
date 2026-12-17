"""Read-only Cisco IOS driver using Netmiko over SSH and TextFSM."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from typing import Any

from netmiko import ConnectHandler
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoBaseException,
    NetmikoTimeoutException,
    ReadTimeout,
)

from netops_mcp.config import DeviceConfig, DeviceCredentials
from netops_mcp.drivers.base import (
    BaseDriver,
    DriverAuthenticationError,
    DriverCommandError,
    DriverConnectionError,
    DriverTimeoutError,
    clamp_int_param,
)
from netops_mcp.security import validate_cisco_command, validate_target_host

_PING_SUMMARY_RE = re.compile(
    r"Success rate is (\d+) percent \((\d+)/(\d+)\)"
    r"(?:, round-trip min/avg/max = (\d+)/(\d+)/(\d+) ms)?"
)
_TRACEROUTE_HOP_RE = re.compile(r"^\s*(\d+)\s+(.+)$")


def _normalize_textfsm_output(result: Any) -> list[dict[str, Any]]:
    """Normalize Netmiko TextFSM output into a JSON-serializable list of dicts."""
    if isinstance(result, list):
        return [item for item in result if isinstance(item, dict)]
    if isinstance(result, str):
        cleaned = result.strip()
        return [{"raw_output": cleaned}] if cleaned else []
    return []


def _parse_cisco_ping_output(raw_output: str, target: str, count: int) -> dict[str, Any]:
    match = _PING_SUMMARY_RE.search(raw_output)
    if match:
        success_rate = int(match.group(1))
        received = int(match.group(2))
        sent = int(match.group(3))
        rtt_min = int(match.group(4)) if match.group(4) is not None else None
        rtt_avg = int(match.group(5)) if match.group(5) is not None else None
        rtt_max = int(match.group(6)) if match.group(6) is not None else None
    else:
        success_rate = 0
        received = 0
        sent = count
        rtt_min = rtt_avg = rtt_max = None

    return {
        "target": target,
        "count": count,
        "sent": sent,
        "received": received,
        "success_rate_percent": success_rate,
        "rtt_min_ms": rtt_min,
        "rtt_avg_ms": rtt_avg,
        "rtt_max_ms": rtt_max,
        "raw_output": raw_output.strip(),
    }


def _parse_cisco_traceroute_output(
    raw_output: str,
    target: str,
    max_hops: int,
) -> dict[str, Any]:
    hops: list[dict[str, Any]] = []
    for line in raw_output.splitlines():
        match = _TRACEROUTE_HOP_RE.match(line)
        if match:
            hops.append(
                {
                    "hop": int(match.group(1)),
                    "detail": " ".join(match.group(2).split()),
                }
            )
    return {
        "target": target,
        "max_hops": max_hops,
        "hops": hops,
        "raw_output": raw_output.strip(),
    }


class CiscoDriver(BaseDriver):
    """Async read-only driver for Cisco IOS devices via Netmiko SSH."""

    def __init__(
        self,
        device_name: str,
        config: DeviceConfig,
        credentials: DeviceCredentials,
        *,
        connection_factory: Callable[..., Any] = ConnectHandler,
    ) -> None:
        super().__init__(device_name, config, credentials)
        self._connection_factory = connection_factory

    def _build_connection_params(self) -> dict[str, Any]:
        params: dict[str, Any] = {
            "device_type": "cisco_ios",
            "host": self.config.host,
            "port": self.config.port,
            "username": self.credentials.username,
            "password": self.credentials.password.get_secret_value(),
            "conn_timeout": self.config.timeout,
            "read_timeout_override": self.config.timeout,
        }
        if self.credentials.secret is not None:
            params["secret"] = self.credentials.secret.get_secret_value()
        return params

    def _execute_sync(self, command: str, use_textfsm: bool) -> Any:
        params = self._build_connection_params()
        try:
            with self._connection_factory(**params) as conn:
                if params.get("secret"):
                    conn.enable()
                return conn.send_command(command, use_textfsm=use_textfsm)
        except NetmikoAuthenticationException as exc:
            raise DriverAuthenticationError(
                f"SSH authentication failed for Cisco device '{self.device_name}' ({self.config.host}).",
                device_name=self.device_name,
            ) from exc
        except (NetmikoTimeoutException, ReadTimeout, TimeoutError) as exc:
            raise DriverTimeoutError(
                f"SSH timeout on Cisco device '{self.device_name}' ({self.config.host}) "
                f"while running '{command}'.",
                device_name=self.device_name,
            ) from exc
        except (OSError, NetmikoBaseException) as exc:
            raise DriverConnectionError(
                f"SSH connection error on Cisco device '{self.device_name}' ({self.config.host}): {exc}",
                device_name=self.device_name,
            ) from exc
        except Exception as exc:
            raise DriverCommandError(
                f"Unexpected error executing '{command}' on Cisco device '{self.device_name}': {exc}",
                device_name=self.device_name,
            ) from exc

    async def _run_command(self, command: str, *, use_textfsm: bool = False) -> Any:
        validated_cmd = validate_cisco_command(command)
        return await asyncio.to_thread(self._execute_sync, validated_cmd, use_textfsm)

    async def get_interfaces(self) -> list[dict[str, Any]]:
        result = await self._run_command("show interfaces", use_textfsm=True)
        return _normalize_textfsm_output(result)

    async def get_routing_table(self) -> list[dict[str, Any]]:
        result = await self._run_command("show ip route", use_textfsm=True)
        return _normalize_textfsm_output(result)

    async def get_arp_table(self) -> list[dict[str, Any]]:
        result = await self._run_command("show ip arp", use_textfsm=True)
        return _normalize_textfsm_output(result)

    async def get_logs(self, lines: int = 50) -> list[dict[str, Any]]:
        bounded_lines = clamp_int_param(lines, "lines", 1, 500)
        raw = await self._run_command("show logging", use_textfsm=False)
        if not isinstance(raw, str):
            return []
        non_empty = [line.strip() for line in raw.splitlines() if line.strip()]
        recent = non_empty[-bounded_lines:]
        return [{"line": line} for line in recent]

    async def run_ping(
        self,
        target: str,
        count: int = 4,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        safe_target = validate_target_host(target)
        bounded_count = clamp_int_param(count, "count", 1, 20)

        parts = ["ping"]
        if vrf:
            parts.extend(["vrf", vrf.strip()])
        parts.extend([safe_target, "repeat", str(bounded_count)])
        if source:
            parts.extend(["source", source.strip()])

        raw = await self._run_command(" ".join(parts), use_textfsm=False)
        return _parse_cisco_ping_output(str(raw), safe_target, bounded_count)

    async def run_traceroute(
        self,
        target: str,
        max_hops: int = 15,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        safe_target = validate_target_host(target)
        bounded_hops = clamp_int_param(max_hops, "max_hops", 1, 64)

        parts = ["traceroute"]
        if vrf:
            parts.extend(["vrf", vrf.strip()])
        parts.extend([safe_target, "numeric", "ttl", "1", str(bounded_hops)])
        if source:
            parts.extend(["source", source.strip()])

        raw = await self._run_command(" ".join(parts), use_textfsm=False)
        return _parse_cisco_traceroute_output(str(raw), safe_target, bounded_hops)
