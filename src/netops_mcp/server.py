"""Read-only NetOps MCP server exposing network diagnostic tools over stdio."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import SecretStr

from netops_mcp.config import (
    ConfigurationError,
    DeviceConfig,
    DeviceCredentials,
    InventoryConfig,
    Settings,
    load_env_map,
    load_inventory,
)
from netops_mcp.drivers import (
    BaseDriver,
    DriverAuthenticationError,
    DriverCommandError,
    DriverConnectionError,
    DriverTimeoutError,
    MockDriver,
    create_driver,
)
from netops_mcp.security import SecurityViolationError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("netops_mcp.server")

DriverFactory = Callable[[str, DeviceConfig, DeviceCredentials], BaseDriver]

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

_DIAGNOSTIC_PROBE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)


def _error_response(
    error_type: str,
    message: str,
    *,
    device_name: str | None = None,
    hint: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False,
        "error_type": error_type,
        "message": message,
    }
    if device_name is not None:
        payload["device"] = device_name
    if hint is not None:
        payload["hint"] = hint
    return payload


def _resolve_paths(
    inventory_path: Path | str | None,
    env_file: Path | str | None,
) -> tuple[Path, Path | None]:
    settings = Settings()
    resolved_inv = Path(inventory_path) if inventory_path is not None else settings.inventory_path
    resolved_env = Path(env_file) if env_file is not None else Path(".env")
    return resolved_inv, resolved_env


def _default_mock_inventory() -> InventoryConfig:
    return InventoryConfig(
        devices={
            "mikrotik-core": DeviceConfig(
                vendor="mikrotik",
                host="192.0.2.10",
                port=443,
                protocol="https",
                verify_ssl=False,
                username_env="MOCK_USER",
                password_env="MOCK_PASS",
                description="Simulated MikroTik RouterOS v7 (--mock)",
            ),
            "cisco-edge": DeviceConfig(
                vendor="cisco_ios",
                host="192.0.2.20",
                port=22,
                username_env="MOCK_USER",
                password_env="MOCK_PASS",
                description="Simulated Cisco IOS router (--mock)",
            ),
        }
    )


def _load_effective_inventory(
    inventory_path: Path | str | None,
    env_file: Path | str | None,
    *,
    mock: bool,
) -> tuple[InventoryConfig, Path | None]:
    inv_path, resolved_env = _resolve_paths(inventory_path, env_file)
    if mock and not inv_path.is_file():
        return _default_mock_inventory(), resolved_env
    return load_inventory(inv_path), resolved_env


async def _run_device_action(
    device_name: str,
    action: Callable[[BaseDriver], Awaitable[Any]],
    *,
    inventory_path: Path | str | None = None,
    env_file: Path | str | None = None,
    driver_factory: DriverFactory = create_driver,
    mock: bool = False,
) -> dict[str, Any]:
    """Load device config, instantiate its driver, run a read-only action, and map errors."""
    try:
        inventory, resolved_env = _load_effective_inventory(
            inventory_path, env_file, mock=mock
        )
        device_cfg = inventory.get_device(device_name)
        if mock:
            credentials = DeviceCredentials(
                username="mock_ro",
                password=SecretStr("mock_password"),
            )
            effective_factory: DriverFactory = MockDriver
        else:
            env_map = load_env_map(resolved_env)
            credentials = device_cfg.resolve_credentials(env_map)
            effective_factory = driver_factory

        async with effective_factory(device_name, device_cfg, credentials) as driver:
            result = await action(driver)

        return {
            "ok": True,
            "device": device_name,
            "vendor": device_cfg.vendor,
            "data": result,
        }
    except ConfigurationError as exc:
        logger.warning("Configuration error for '%s': %s", device_name, exc)
        return _error_response(
            "configuration_error",
            str(exc),
            device_name=device_name,
            hint="Verify inventory.yaml and required credential variables in .env.",
        )
    except SecurityViolationError as exc:
        logger.warning("Blocked security violation for '%s': %s", device_name, exc)
        return _error_response(
            "security_violation",
            str(exc),
            device_name=device_name,
            hint="Only strict read-only diagnostic commands and parameters are permitted.",
        )
    except DriverAuthenticationError as exc:
        logger.warning("Authentication error for '%s': %s", device_name, exc)
        return _error_response(
            "authentication_error",
            str(exc),
            device_name=device_name,
            hint="Check username/password/enable secret in .env and read-only permissions on the device.",
        )
    except DriverTimeoutError as exc:
        logger.warning("Timeout error for '%s': %s", device_name, exc)
        return _error_response(
            "timeout_error",
            str(exc),
            device_name=device_name,
            hint="Device did not respond before timeout. Check reachability and service responsiveness.",
        )
    except DriverConnectionError as exc:
        logger.warning("Connection error for '%s': %s", device_name, exc)
        return _error_response(
            "connection_error",
            str(exc),
            device_name=device_name,
            hint="Verify host/port, routing/firewall rules, and that RouterOS REST API or Cisco SSH is enabled.",
        )
    except (DriverCommandError, ValueError) as exc:
        logger.warning("Command/parameter error for '%s': %s", device_name, exc)
        return _error_response(
            "command_error",
            str(exc),
            device_name=device_name,
        )
    except Exception as exc:  # pragma: no cover - defensive fallback
        logger.exception("Unexpected error on device '%s'", device_name)
        return _error_response(
            "internal_error",
            f"Unexpected server error: {exc}",
            device_name=device_name,
        )


def create_mcp_server(
    *,
    inventory_path: Path | str | None = None,
    env_file: Path | str | None = None,
    driver_factory: DriverFactory = create_driver,
    mock: bool = False,
) -> MCPServer:
    """Create and configure the read-only NetOps MCPServer instance."""
    server = MCPServer(
        name="netops-mcp-agent",
        title="Read-Only NetOps MCP Server",
        description=(
            "Strict read-only network diagnostics server for MikroTik RouterOS v7 "
            "and Cisco IOS devices."
        ),
        instructions=(
            "Use list_devices first to discover configured router names, then inspect "
            "interfaces, routing tables, ARP entries, logs, ping, and traceroute. "
            "All operations are strictly read-only."
        ),
    )

    @server.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def list_devices() -> dict[str, Any]:
        """List all configured network devices from the inventory without exposing secrets.

        Call this tool first to discover valid `device_name` identifiers, vendors
        (`mikrotik` or `cisco_ios`), management hosts, and descriptions before
        calling any diagnostic tool.
        """
        try:
            inventory, _ = _load_effective_inventory(
                inventory_path, env_file, mock=mock
            )
        except ConfigurationError as exc:
            return _error_response(
                "configuration_error",
                str(exc),
                hint="Create inventory.yaml from inventory.example.yaml and configure .env.",
            )

        devices = [
            {
                "device_name": name,
                "vendor": cfg.vendor,
                "host": cfg.host,
                "port": cfg.port,
                "protocol": cfg.protocol if cfg.vendor == "mikrotik" else "ssh",
                "description": cfg.description,
            }
            for name, cfg in sorted(inventory.devices.items())
        ]
        return {"ok": True, "mock": mock, "count": len(devices), "devices": devices}

    @server.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def get_interfaces(device_name: str) -> dict[str, Any]:
        """Retrieve interface status, link/protocol state, MTU, MAC, and counters.

        Use this tool to check whether a physical, VLAN, or tunnel interface is
        administratively disabled or operationally down, or experiencing errors.
        """
        return await _run_device_action(
            device_name,
            lambda driver: driver.get_interfaces(),
            inventory_path=inventory_path,
            env_file=env_file,
            driver_factory=driver_factory,
            mock=mock,
        )

    @server.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def get_routing_table(device_name: str) -> dict[str, Any]:
        """Retrieve the active IP routing table from the specified device.

        Use this tool to verify default routes, static routes, connected subnets,
        and dynamic routes (OSPF/BGP) when diagnosing reachability failures.
        """
        return await _run_device_action(
            device_name,
            lambda driver: driver.get_routing_table(),
            inventory_path=inventory_path,
            env_file=env_file,
            driver_factory=driver_factory,
            mock=mock,
        )

    @server.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def get_arp_table(device_name: str) -> dict[str, Any]:
        """Retrieve the IP-to-MAC ARP table from the specified device.

        Use this tool to diagnose Layer 2 neighbor resolution issues on LAN/VLAN
        segments and verify whether a next-hop or host MAC address is learned.
        """
        return await _run_device_action(
            device_name,
            lambda driver: driver.get_arp_table(),
            inventory_path=inventory_path,
            env_file=env_file,
            driver_factory=driver_factory,
            mock=mock,
        )

    @server.tool(annotations=_READ_ONLY_ANNOTATIONS)
    async def get_logs(device_name: str, lines: int = 50) -> dict[str, Any]:
        """Retrieve the most recent system log entries from the device (1 to 500 lines).

        Use this tool to inspect interface flaps, routing adjacency changes,
        authentication warnings, or recent operational events.
        """
        return await _run_device_action(
            device_name,
            lambda driver: driver.get_logs(lines=lines),
            inventory_path=inventory_path,
            env_file=env_file,
            driver_factory=driver_factory,
            mock=mock,
        )

    @server.tool(annotations=_DIAGNOSTIC_PROBE_ANNOTATIONS)
    async def run_ping(
        device_name: str,
        target: str,
        count: int = 4,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        """Run a read-only ICMP ping from the network device toward a target IP or hostname.

        Args:
            device_name: Configured device identifier from `list_devices`.
            target: Destination IPv4/IPv6 address or valid hostname (e.g. `8.8.8.8`).
            count: Number of ICMP echo packets (1 to 20, default 4).
            source: Optional source interface name or source IP address.
            vrf: Optional VRF or MikroTik routing-table name.
        """
        return await _run_device_action(
            device_name,
            lambda driver: driver.run_ping(
                target=target,
                count=count,
                source=source,
                vrf=vrf,
            ),
            inventory_path=inventory_path,
            env_file=env_file,
            driver_factory=driver_factory,
            mock=mock,
        )

    @server.tool(annotations=_DIAGNOSTIC_PROBE_ANNOTATIONS)
    async def run_traceroute(
        device_name: str,
        target: str,
        max_hops: int = 15,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        """Run a read-only traceroute from the network device to trace the L3 path.

        Args:
            device_name: Configured device identifier from `list_devices`.
            target: Destination IPv4/IPv6 address or valid hostname.
            max_hops: Maximum TTL hop limit (1 to 64, default 15).
            source: Optional source interface name or source IP address.
            vrf: Optional VRF or MikroTik routing-table name.
        """
        return await _run_device_action(
            device_name,
            lambda driver: driver.run_traceroute(
                target=target,
                max_hops=max_hops,
                source=source,
                vrf=vrf,
            ),
            inventory_path=inventory_path,
            env_file=env_file,
            driver_factory=driver_factory,
            mock=mock,
        )

    return server


mcp = create_mcp_server(mock=os.getenv("NETOPS_MOCK", "").strip() == "1")


def main(argv: list[str] | None = None) -> None:
    """Entry point for running the NetOps MCP server over stdio."""
    parser = argparse.ArgumentParser(
        prog="netops-mcp",
        description="Strict read-only NetOps MCP server for MikroTik RouterOS v7 and Cisco IOS.",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run with built-in simulated MikroTik/Cisco devices (no live routers required).",
    )
    args = parser.parse_args(argv)

    use_mock = args.mock or os.getenv("NETOPS_MOCK", "").strip() == "1"
    server = create_mcp_server(mock=True) if use_mock else mcp
    if use_mock:
        logger.info("Starting netops-mcp in --mock simulation mode.")
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
