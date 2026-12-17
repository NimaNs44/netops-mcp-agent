"""Built-in mock driver for offline demos and --mock mode without live routers."""

from __future__ import annotations

from typing import Any

from netops_mcp.config import DeviceConfig, DeviceCredentials
from netops_mcp.drivers.base import BaseDriver, clamp_int_param
from netops_mcp.security import validate_target_host


class MockDriver(BaseDriver):
    """Simulated read-only driver returning realistic MikroTik/Cisco diagnostic data."""

    def __init__(
        self,
        device_name: str,
        config: DeviceConfig,
        credentials: DeviceCredentials,
    ) -> None:
        super().__init__(device_name, config, credentials)

    async def get_interfaces(self) -> list[dict[str, Any]]:
        if self.config.vendor == "mikrotik":
            return [
                {
                    "name": "ether1",
                    "type": "ether",
                    "mac_address": "0C:FE:3D:0B:00:00",
                    "mtu": "1500",
                    "running": True,
                    "disabled": False,
                    "comment": "WAN uplink (simulated)",
                    "rx_byte": "1048576",
                    "tx_byte": "2097152",
                },
                {
                    "name": "vlan20",
                    "type": "vlan",
                    "mac_address": "0C:FE:3D:0B:00:01",
                    "mtu": "1500",
                    "running": False,
                    "disabled": True,
                    "comment": "VLAN 20 (simulated down interface)",
                    "rx_byte": "0",
                    "tx_byte": "0",
                },
            ]
        return [
            {
                "interface": "GigabitEthernet0/0",
                "link_status": "up",
                "protocol_status": "up",
                "ip_address": "10.0.10.1/24",
                "mtu": "1500",
                "description": "Uplink to Core (simulated)",
            },
            {
                "interface": "GigabitEthernet0/1.20",
                "link_status": "administratively down",
                "protocol_status": "down",
                "ip_address": "10.0.20.1/24",
                "mtu": "1500",
                "description": "VLAN 20 Gateway (simulated)",
            },
        ]

    async def get_routing_table(self) -> list[dict[str, Any]]:
        if self.config.vendor == "mikrotik":
            return [
                {
                    "dst_address": "0.0.0.0/0",
                    "gateway": "192.0.2.1",
                    "routing_table": "main",
                    "distance": "1",
                    "scope": "30",
                    "active": True,
                    "dynamic": False,
                    "static": True,
                    "disabled": False,
                    "comment": "Default route (simulated)",
                },
                {
                    "dst_address": "10.0.20.0/24",
                    "gateway": "vlan20",
                    "routing_table": "main",
                    "distance": "0",
                    "scope": "10",
                    "active": False,
                    "dynamic": True,
                    "static": False,
                    "disabled": False,
                    "comment": "",
                },
            ]
        return [
            {
                "protocol": "S",
                "type": "*",
                "network": "0.0.0.0",
                "prefix_length": "0",
                "distance": "1",
                "metric": "0",
                "nexthop_ip": "10.0.10.254",
                "nexthop_if": "GigabitEthernet0/0",
            }
        ]

    async def get_arp_table(self) -> list[dict[str, Any]]:
        return [
            {
                "address": "192.0.2.1" if self.config.vendor == "mikrotik" else "10.0.10.254",
                "mac_address": "00:50:56:C0:00:01",
                "interface": "ether1" if self.config.vendor == "mikrotik" else "GigabitEthernet0/0",
                "status": "reachable",
                "dynamic": True,
                "complete": True,
            }
        ]

    async def get_logs(self, lines: int = 50) -> list[dict[str, Any]]:
        bounded = clamp_int_param(lines, "lines", 1, 500)
        sample = [
            {
                "time": "2026-01-01 12:00:00",
                "topics": "interface,warning",
                "message": "vlan20 link down (simulated event)",
            },
            {
                "time": "2026-01-01 12:01:05",
                "topics": "system,info",
                "message": f"read-only diagnostics session active on {self.device_name} (mock mode)",
            },
        ]
        return sample[-bounded:]

    async def run_ping(
        self,
        target: str,
        count: int = 4,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        safe_target = validate_target_host(target)
        bounded_count = clamp_int_param(count, "count", 1, 20)
        return {
            "mock": True,
            "target": safe_target,
            "count": bounded_count,
            "sent": bounded_count,
            "received": bounded_count,
            "packet_loss_percent": 0,
            "source": source,
            "vrf": vrf,
            "avg_rtt_ms": 2.4,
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
        return {
            "mock": True,
            "target": safe_target,
            "max_hops": bounded_hops,
            "source": source,
            "vrf": vrf,
            "hops": [
                {"hop": 1, "address": "192.0.2.1", "avg_ms": 1.1},
                {"hop": 2, "address": safe_target, "avg_ms": 4.2},
            ],
        }
