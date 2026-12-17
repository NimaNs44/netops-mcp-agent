"""Unit tests for the NetOps MCP server tool registration and error handling."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from unittest.mock import patch

import pytest

from netops_mcp.config import DeviceConfig, DeviceCredentials
from netops_mcp.drivers import (
    BaseDriver,
    DriverAuthenticationError,
    DriverConnectionError,
    DriverTimeoutError,
)
from netops_mcp.security import SecurityViolationError, validate_target_host
from netops_mcp.server import create_mcp_server, main


class FakeDriver(BaseDriver):
    """In-memory fake driver for testing MCP tool dispatch and error paths."""

    def __init__(
        self,
        device_name: str,
        config: DeviceConfig,
        credentials: DeviceCredentials,
        *,
        error_to_raise: Exception | None = None,
    ) -> None:
        super().__init__(device_name, config, credentials)
        self.error_to_raise = error_to_raise

    def _maybe_fail(self) -> None:
        if self.error_to_raise is not None:
            raise self.error_to_raise

    async def get_interfaces(self) -> list[dict[str, Any]]:
        self._maybe_fail()
        return [{"name": "ether1", "running": True}]

    async def get_routing_table(self) -> list[dict[str, Any]]:
        self._maybe_fail()
        return [{"dst_address": "0.0.0.0/0", "gateway": "10.0.0.1"}]

    async def get_arp_table(self) -> list[dict[str, Any]]:
        self._maybe_fail()
        return [{"address": "10.0.0.1", "mac_address": "00:11:22:33:44:55"}]

    async def get_logs(self, lines: int = 50) -> list[dict[str, Any]]:
        self._maybe_fail()
        return [{"message": f"last {lines} log entries"}]

    async def run_ping(
        self,
        target: str,
        count: int = 4,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        self._maybe_fail()
        safe = validate_target_host(target)
        return {"target": safe, "sent": count, "received": count, "source": source, "vrf": vrf}

    async def run_traceroute(
        self,
        target: str,
        max_hops: int = 15,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        self._maybe_fail()
        safe = validate_target_host(target)
        return {"target": safe, "max_hops": max_hops, "hops": [{"hop": 1, "detail": "10.0.0.1"}]}


@pytest.fixture
def temp_env_and_inventory(tmp_path: Path) -> tuple[Path, Path]:
    inv = tmp_path / "inventory.yaml"
    inv.write_text(
        """
devices:
  mikrotik-core:
    vendor: mikrotik
    host: 192.168.100.1
    protocol: http
    username_env: TEST_MK_USER
    password_env: TEST_MK_PASS
    description: Lab MikroTik
  cisco-edge:
    vendor: cisco_ios
    host: 192.168.100.2
    username_env: TEST_CS_USER
    password_env: TEST_CS_PASS
    description: Lab Cisco
""",
        encoding="utf-8",
    )
    env = tmp_path / ".env"
    env.write_text(
        "TEST_MK_USER=ro\nTEST_MK_PASS=pw1\nTEST_CS_USER=ro2\nTEST_CS_PASS=pw2\n",
        encoding="utf-8",
    )
    return inv, env


def _extract_payload(call_result: Any) -> dict[str, Any]:
    if getattr(call_result, "structured_content", None) is not None:
        return call_result.structured_content
    text = call_result.content[0].text
    return json.loads(text)


class TestMCPServer:
    async def test_tools_registered_with_readonly_annotations(
        self,
        temp_env_and_inventory: tuple[Path, Path],
    ) -> None:
        inv, env = temp_env_and_inventory
        server = create_mcp_server(inventory_path=inv, env_file=env)
        tools = await server.list_tools()
        by_name = {tool.name: tool for tool in tools}

        expected_tools = {
            "list_devices",
            "get_interfaces",
            "get_routing_table",
            "get_arp_table",
            "get_logs",
            "run_ping",
            "run_traceroute",
        }
        assert expected_tools.issubset(by_name.keys())
        for name in expected_tools:
            annotations = by_name[name].annotations
            assert annotations is not None
            assert annotations.read_only_hint is True
            assert annotations.destructive_hint is False

    async def test_list_devices_and_diagnostic_tools_succeed(
        self,
        temp_env_and_inventory: tuple[Path, Path],
    ) -> None:
        inv, env = temp_env_and_inventory
        server = create_mcp_server(
            inventory_path=inv,
            env_file=env,
            driver_factory=lambda name, cfg, creds: FakeDriver(name, cfg, creds),
        )

        devices_res = _extract_payload(await server.call_tool("list_devices", {}))
        assert devices_res["ok"] is True
        assert devices_res["count"] == 2
        serialized = json.dumps(devices_res)
        assert "pw1" not in serialized
        assert "pw2" not in serialized

        ifaces_res = _extract_payload(
            await server.call_tool("get_interfaces", {"device_name": "mikrotik-core"})
        )
        assert ifaces_res["ok"] is True
        assert ifaces_res["data"][0]["name"] == "ether1"

        routes_res = _extract_payload(
            await server.call_tool("get_routing_table", {"device_name": "cisco-edge"})
        )
        assert routes_res["ok"] is True
        assert routes_res["vendor"] == "cisco_ios"

        arp_res = _extract_payload(
            await server.call_tool("get_arp_table", {"device_name": "mikrotik-core"})
        )
        assert arp_res["ok"] is True

        logs_res = _extract_payload(
            await server.call_tool("get_logs", {"device_name": "mikrotik-core", "lines": 25})
        )
        assert logs_res["ok"] is True
        assert "25" in logs_res["data"][0]["message"]

        ping_res = _extract_payload(
            await server.call_tool(
                "run_ping",
                {"device_name": "mikrotik-core", "target": "8.8.8.8", "count": 4},
            )
        )
        assert ping_res["ok"] is True
        assert ping_res["data"]["sent"] == 4

        trace_res = _extract_payload(
            await server.call_tool(
                "run_traceroute",
                {"device_name": "cisco-edge", "target": "8.8.8.8", "max_hops": 10},
            )
        )
        assert trace_res["ok"] is True
        assert trace_res["data"]["max_hops"] == 10

    async def test_diagnostic_error_handling_without_crashing(
        self,
        temp_env_and_inventory: tuple[Path, Path],
        tmp_path: Path,
    ) -> None:
        inv, env = temp_env_and_inventory

        missing_server = create_mcp_server(
            inventory_path=tmp_path / "does_not_exist.yaml",
            env_file=env,
        )
        missing_res = _extract_payload(await missing_server.call_tool("list_devices", {}))
        assert missing_res["ok"] is False
        assert missing_res["error_type"] == "configuration_error"

        server_unknown = create_mcp_server(inventory_path=inv, env_file=env)
        unknown_res = _extract_payload(
            await server_unknown.call_tool("get_interfaces", {"device_name": "unknown-router"})
        )
        assert unknown_res["ok"] is False
        assert unknown_res["error_type"] == "configuration_error"

        for exc, expected_type in [
            (DriverAuthenticationError("bad creds"), "authentication_error"),
            (DriverTimeoutError("timed out"), "timeout_error"),
            (DriverConnectionError("refused"), "connection_error"),
            (SecurityViolationError("blocked"), "security_violation"),
        ]:
            err_server = create_mcp_server(
                inventory_path=inv,
                env_file=env,
                driver_factory=lambda name, cfg, creds, e=exc: FakeDriver(
                    name, cfg, creds, error_to_raise=e
                ),
            )
            res = _extract_payload(
                await err_server.call_tool("get_interfaces", {"device_name": "mikrotik-core"})
            )
            assert res["ok"] is False
            assert res["error_type"] == expected_type

        sec_server = create_mcp_server(
            inventory_path=inv,
            env_file=env,
            driver_factory=lambda name, cfg, creds: FakeDriver(name, cfg, creds),
        )
        sec_res = _extract_payload(
            await sec_server.call_tool(
                "run_ping",
                {"device_name": "mikrotik-core", "target": "8.8.8.8; reload"},
            )
        )
        assert sec_res["ok"] is False
        assert sec_res["error_type"] == "security_violation"

    async def test_mock_mode_works_without_inventory_or_env(
        self,
        tmp_path: Path,
    ) -> None:
        mock_server = create_mcp_server(
            inventory_path=tmp_path / "missing_inventory.yaml",
            env_file=tmp_path / "missing.env",
            mock=True,
        )

        devices_res = _extract_payload(await mock_server.call_tool("list_devices", {}))
        assert devices_res["ok"] is True
        assert devices_res["mock"] is True
        assert devices_res["count"] == 2

        mk_ifaces = _extract_payload(
            await mock_server.call_tool("get_interfaces", {"device_name": "mikrotik-core"})
        )
        assert mk_ifaces["ok"] is True
        assert any(iface["name"] == "vlan20" and iface["disabled"] is True for iface in mk_ifaces["data"])

        cs_routes = _extract_payload(
            await mock_server.call_tool("get_routing_table", {"device_name": "cisco-edge"})
        )
        assert cs_routes["ok"] is True
        assert cs_routes["vendor"] == "cisco_ios"

        ping_res = _extract_payload(
            await mock_server.call_tool(
                "run_ping",
                {"device_name": "mikrotik-core", "target": "8.8.8.8", "count": 3},
            )
        )
        assert ping_res["ok"] is True
        assert ping_res["data"]["mock"] is True
        assert ping_res["data"]["sent"] == 3

        sec_blocked = _extract_payload(
            await mock_server.call_tool(
                "run_ping",
                {"device_name": "mikrotik-core", "target": "8.8.8.8; reboot"},
            )
        )
        assert sec_blocked["ok"] is False
        assert sec_blocked["error_type"] == "security_violation"

    def test_main_cli_mock_flag_runs_stdio(self) -> None:
        with patch("netops_mcp.server.MCPServer.run") as mock_run:
            main(["--mock"])
        mock_run.assert_called_once_with(transport="stdio")
