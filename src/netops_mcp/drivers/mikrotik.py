"""Read-only MikroTik RouterOS v7 driver over the official REST API."""

from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from netops_mcp.config import DeviceConfig, DeviceCredentials
from netops_mcp.drivers.base import (
    BaseDriver,
    DriverAuthenticationError,
    DriverCommandError,
    DriverConnectionError,
    DriverTimeoutError,
    clamp_int_param,
)
from netops_mcp.security import validate_mikrotik_request, validate_target_host


def _build_diagnostic_options(
    source: str | None = None,
    vrf: str | None = None,
) -> dict[str, Any]:
    """Build optional MikroTik ping/traceroute source and routing-table parameters."""
    options: dict[str, Any] = {}
    if source:
        cleaned_source = source.strip()
        try:
            ipaddress.ip_address(cleaned_source)
            options["src-address"] = cleaned_source
        except ValueError:
            options["interface"] = cleaned_source
    if vrf:
        options["routing-table"] = vrf.strip()
    return options


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() == "true"


class MikroTikDriver(BaseDriver):
    """Async read-only driver for MikroTik RouterOS v7 using REST API."""

    def __init__(
        self,
        device_name: str,
        config: DeviceConfig,
        credentials: DeviceCredentials,
        *,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(device_name, config, credentials)
        self._external_client = client is not None
        self._client = client

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            base_url = f"{self.config.protocol}://{self.config.host}:{self.config.port}"
            self._client = httpx.AsyncClient(
                base_url=base_url,
                auth=(
                    self.credentials.username,
                    self.credentials.password.get_secret_value(),
                ),
                verify=self.config.verify_ssl,
                timeout=httpx.Timeout(self.config.timeout),
                headers={"Accept": "application/json"},
            )
        return self._client

    async def close(self) -> None:
        """Close the internally managed AsyncClient, if any."""
        if self._client is not None and not self._external_client:
            await self._client.aclose()
            self._client = None

    async def _request(
        self,
        method: str,
        endpoint: str,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        norm_method, norm_endpoint, norm_payload = validate_mikrotik_request(
            method, endpoint, payload
        )
        client = self._get_client()
        try:
            response = await client.request(
                norm_method,
                norm_endpoint,
                json=norm_payload,
            )
        except httpx.TimeoutException as exc:
            raise DriverTimeoutError(
                f"Timed out connecting to MikroTik device '{self.device_name}' ({self.config.host}).",
                device_name=self.device_name,
            ) from exc
        except httpx.RequestError as exc:
            raise DriverConnectionError(
                f"Failed to reach MikroTik device '{self.device_name}' ({self.config.host}): {exc}",
                device_name=self.device_name,
            ) from exc

        if response.status_code in (401, 403):
            raise DriverAuthenticationError(
                f"Authentication failed for MikroTik device '{self.device_name}' "
                f"(HTTP {response.status_code}).",
                device_name=self.device_name,
            )

        if response.status_code >= 400:
            detail = response.text.strip()[:300]
            raise DriverCommandError(
                f"MikroTik REST API error on '{self.device_name}' "
                f"(HTTP {response.status_code} at {norm_endpoint}): {detail}",
                device_name=self.device_name,
            )

        try:
            return response.json()
        except ValueError as exc:
            raise DriverCommandError(
                f"Invalid JSON response from MikroTik '{self.device_name}' at {norm_endpoint}.",
                device_name=self.device_name,
            ) from exc

    async def get_interfaces(self) -> list[dict[str, Any]]:
        raw = await self._request("GET", "/rest/interface")
        if not isinstance(raw, list):
            return []
        return [
            {
                "name": item.get("name", ""),
                "type": item.get("type", ""),
                "mac_address": item.get("mac-address", ""),
                "mtu": item.get("actual-mtu") or item.get("mtu"),
                "running": _as_bool(item.get("running")),
                "disabled": _as_bool(item.get("disabled")),
                "comment": item.get("comment", ""),
                "rx_byte": item.get("rx-byte"),
                "tx_byte": item.get("tx-byte"),
            }
            for item in raw
            if isinstance(item, dict)
        ]

    async def get_routing_table(self) -> list[dict[str, Any]]:
        raw = await self._request("GET", "/rest/ip/route")
        if not isinstance(raw, list):
            return []
        return [
            {
                "dst_address": item.get("dst-address", ""),
                "gateway": item.get("gateway", ""),
                "routing_table": item.get("routing-table", "main"),
                "distance": item.get("distance"),
                "scope": item.get("scope"),
                "active": _as_bool(item.get("active")),
                "dynamic": _as_bool(item.get("dynamic")),
                "static": _as_bool(item.get("static")),
                "disabled": _as_bool(item.get("disabled")),
                "comment": item.get("comment", ""),
            }
            for item in raw
            if isinstance(item, dict)
        ]

    async def get_arp_table(self) -> list[dict[str, Any]]:
        raw = await self._request("GET", "/rest/ip/arp")
        if not isinstance(raw, list):
            return []
        return [
            {
                "address": item.get("address", ""),
                "mac_address": item.get("mac-address", ""),
                "interface": item.get("interface", ""),
                "status": item.get("status", ""),
                "dynamic": _as_bool(item.get("dynamic")),
                "complete": _as_bool(item.get("complete")),
                "disabled": _as_bool(item.get("disabled")),
                "comment": item.get("comment", ""),
            }
            for item in raw
            if isinstance(item, dict)
        ]

    async def get_logs(self, lines: int = 50) -> list[dict[str, Any]]:
        bounded_lines = clamp_int_param(lines, "lines", 1, 500)
        raw = await self._request("GET", "/rest/log")
        if not isinstance(raw, list):
            return []
        recent = [item for item in raw[-bounded_lines:] if isinstance(item, dict)]
        return [
            {
                "time": item.get("time", ""),
                "topics": item.get("topics", ""),
                "message": item.get("message", ""),
            }
            for item in recent
        ]

    async def run_ping(
        self,
        target: str,
        count: int = 4,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        safe_target = validate_target_host(target)
        bounded_count = clamp_int_param(count, "count", 1, 20)
        payload: dict[str, Any] = {
            "address": safe_target,
            "count": bounded_count,
            **_build_diagnostic_options(source=source, vrf=vrf),
        }

        raw = await self._request("POST", "/rest/ping", payload=payload)
        probes = raw if isinstance(raw, list) else []

        sent = len(probes)
        received = 0
        packet_loss_percent: int | None = None
        if probes and isinstance(probes[-1], dict):
            last = probes[-1]
            if "sent" in last and "received" in last:
                sent = int(last["sent"])
                received = int(last["received"])
            else:
                received = sum(
                    1 for entry in probes if isinstance(entry, dict) and not entry.get("status")
                )
            if "packet-loss" in last:
                packet_loss_percent = int(last["packet-loss"])

        if packet_loss_percent is None and sent > 0:
            packet_loss_percent = round(((sent - received) / sent) * 100)

        return {
            "target": safe_target,
            "count": bounded_count,
            "sent": sent,
            "received": received,
            "packet_loss_percent": packet_loss_percent if packet_loss_percent is not None else 100,
            "probes": probes,
        }

    async def run_traceroute(
        self,
        target: str,
        max_hops: int = 15,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        safe_target = validate_target_host(target)
        bounded_hops = clamp_int_param(max_hops, "max_hops", 1, 64)
        payload: dict[str, Any] = {
            "address": safe_target,
            "count": 1,
            "max-hops": bounded_hops,
            **_build_diagnostic_options(source=source, vrf=vrf),
        }

        raw = await self._request("POST", "/rest/tool/traceroute", payload=payload)
        hops = raw if isinstance(raw, list) else []
        return {
            "target": safe_target,
            "max_hops": bounded_hops,
            "hops": hops,
        }
