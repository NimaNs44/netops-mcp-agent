"""Unit tests for MikroTik and Cisco device drivers using mocks."""

from __future__ import annotations

from unittest.mock import MagicMock

import httpx
import pytest
import respx
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
from pydantic import SecretStr

from netops_mcp.config import DeviceConfig, DeviceCredentials
from netops_mcp.drivers import (
    CiscoDriver,
    DriverAuthenticationError,
    DriverCommandError,
    DriverConnectionError,
    DriverTimeoutError,
    MikroTikDriver,
    create_driver,
)
from netops_mcp.security import SecurityViolationError


@pytest.fixture
def mikrotik_config() -> DeviceConfig:
    return DeviceConfig(
        vendor="mikrotik",
        host="192.168.100.1",
        port=443,
        protocol="https",
        verify_ssl=False,
        username_env="MK_USER",
        password_env="MK_PASS",
        timeout=5.0,
    )


@pytest.fixture
def cisco_config() -> DeviceConfig:
    return DeviceConfig(
        vendor="cisco_ios",
        host="192.168.100.2",
        port=22,
        username_env="CS_USER",
        password_env="CS_PASS",
        secret_env="CS_SECRET",
        timeout=5.0,
    )


@pytest.fixture
def sample_creds() -> DeviceCredentials:
    return DeviceCredentials(
        username="netops_ro",
        password=SecretStr("ro_secret"),
        secret=SecretStr("enable_pw"),
    )


class TestDriverFactory:
    def test_create_driver_returns_expected_classes(
        self,
        mikrotik_config: DeviceConfig,
        cisco_config: DeviceConfig,
        sample_creds: DeviceCredentials,
    ) -> None:
        mk_driver = create_driver("mk-core", mikrotik_config, sample_creds)
        cs_driver = create_driver("cs-edge", cisco_config, sample_creds)
        assert isinstance(mk_driver, MikroTikDriver)
        assert isinstance(cs_driver, CiscoDriver)


class TestMikroTikDriver:
    @respx.mock
    async def test_read_operations(
        self,
        mikrotik_config: DeviceConfig,
        sample_creds: DeviceCredentials,
    ) -> None:
        base = "https://192.168.100.1:443"
        respx.get(f"{base}/rest/interface").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "name": "ether1",
                        "type": "ether",
                        "mac-address": "00:11:22:33:44:55",
                        "actual-mtu": "1500",
                        "running": "true",
                        "disabled": "false",
                        "comment": "WAN",
                        "rx-byte": "1024",
                        "tx-byte": "2048",
                    }
                ],
            )
        )
        respx.get(f"{base}/rest/ip/route").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "dst-address": "0.0.0.0/0",
                        "gateway": "192.168.100.254",
                        "routing-table": "main",
                        "distance": "1",
                        "scope": "30",
                        "active": "true",
                        "dynamic": "false",
                        "static": "true",
                        "disabled": "false",
                    }
                ],
            )
        )
        respx.get(f"{base}/rest/ip/arp").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "address": "192.168.100.254",
                        "mac-address": "AA:BB:CC:DD:EE:FF",
                        "interface": "ether1",
                        "status": "reachable",
                        "dynamic": "true",
                        "complete": "true",
                        "disabled": "false",
                    }
                ],
            )
        )
        respx.get(f"{base}/rest/log").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {"time": "10:00:00", "topics": "system,info", "message": "booted"},
                    {"time": "10:01:00", "topics": "interface,info", "message": "ether1 link up"},
                    {"time": "10:02:00", "topics": "route,debug", "message": "ospf neighbor up"},
                ],
            )
        )

        async with MikroTikDriver("mk-core", mikrotik_config, sample_creds) as driver:
            ifaces = await driver.get_interfaces()
            routes = await driver.get_routing_table()
            arp = await driver.get_arp_table()
            logs = await driver.get_logs(lines=2)

        assert ifaces == [
            {
                "name": "ether1",
                "type": "ether",
                "mac_address": "00:11:22:33:44:55",
                "mtu": "1500",
                "running": True,
                "disabled": False,
                "comment": "WAN",
                "rx_byte": "1024",
                "tx_byte": "2048",
            }
        ]
        assert routes[0]["dst_address"] == "0.0.0.0/0"
        assert routes[0]["active"] is True
        assert arp[0]["address"] == "192.168.100.254"
        assert len(logs) == 2
        assert logs[0]["message"] == "ether1 link up"

    @respx.mock
    async def test_ping_and_traceroute(
        self,
        mikrotik_config: DeviceConfig,
        sample_creds: DeviceCredentials,
    ) -> None:
        base = "https://192.168.100.1:443"
        ping_route = respx.post(f"{base}/rest/ping").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {"seq": "0", "host": "8.8.8.8", "time": "10ms", "sent": "1", "received": "1", "packet-loss": "0"},
                    {"seq": "1", "host": "8.8.8.8", "time": "11ms", "sent": "2", "received": "2", "packet-loss": "0"},
                ],
            )
        )
        trace_route = respx.post(f"{base}/rest/tool/traceroute").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {"address": "192.168.100.254", "loss": "0", "avg": "1ms"},
                    {"address": "8.8.8.8", "loss": "0", "avg": "12ms"},
                ],
            )
        )

        async with MikroTikDriver("mk-core", mikrotik_config, sample_creds) as driver:
            ping_res = await driver.run_ping("8.8.8.8", count=2, source="ether1", vrf="main")
            trace_res = await driver.run_traceroute("8.8.8.8", max_hops=10, source="192.168.100.1")

        assert ping_route.called
        assert ping_res["sent"] == 2
        assert ping_res["received"] == 2
        assert ping_res["packet_loss_percent"] == 0
        assert trace_route.called
        assert len(trace_res["hops"]) == 2

    @respx.mock
    async def test_error_mapping_and_security_block(
        self,
        mikrotik_config: DeviceConfig,
        sample_creds: DeviceCredentials,
    ) -> None:
        base = "https://192.168.100.1:443"
        respx.get(f"{base}/rest/interface").mock(return_value=httpx.Response(401, text="Unauthorized"))
        respx.get(f"{base}/rest/ip/route").mock(return_value=httpx.Response(500, text="Internal error"))
        respx.get(f"{base}/rest/ip/arp").mock(side_effect=httpx.ReadTimeout("timeout"))
        respx.get(f"{base}/rest/log").mock(side_effect=httpx.ConnectError("refused"))

        async with MikroTikDriver("mk-core", mikrotik_config, sample_creds) as driver:
            with pytest.raises(DriverAuthenticationError):
                await driver.get_interfaces()
            with pytest.raises(DriverCommandError):
                await driver.get_routing_table()
            with pytest.raises(DriverTimeoutError):
                await driver.get_arp_table()
            with pytest.raises(DriverConnectionError):
                await driver.get_logs()
            with pytest.raises(SecurityViolationError):
                await driver._request("POST", "/rest/system/reboot", {})


class TestCiscoDriver:
    @staticmethod
    def _mock_factory(send_side_effect: object) -> tuple[MagicMock, MagicMock]:
        conn = MagicMock()
        conn.__enter__.return_value = conn
        conn.__exit__.return_value = None
        if callable(send_side_effect):
            conn.send_command.side_effect = send_side_effect
        else:
            conn.send_command.return_value = send_side_effect
        factory = MagicMock(return_value=conn)
        return factory, conn

    async def test_read_operations_with_textfsm_and_logs(
        self,
        cisco_config: DeviceConfig,
        sample_creds: DeviceCredentials,
    ) -> None:
        def fake_send(command: str, use_textfsm: bool = False):
            if command == "show interfaces" and use_textfsm:
                return [{"interface": "GigabitEthernet0/0", "link_status": "up", "protocol_status": "up"}]
            if command == "show ip route" and use_textfsm:
                return [{"protocol": "C", "network": "192.168.100.0", "prefix_length": "24"}]
            if command == "show ip arp" and use_textfsm:
                return [{"ip_address": "192.168.100.1", "mac_address": "0011.2233.4455"}]
            if command == "show logging":
                return "Syslog logging: enabled\nLog line 1\nLog line 2\nLog line 3\n"
            raise AssertionError(f"Unexpected command: {command}")

        factory, conn = self._mock_factory(fake_send)
        driver = CiscoDriver("cs-edge", cisco_config, sample_creds, connection_factory=factory)

        ifaces = await driver.get_interfaces()
        routes = await driver.get_routing_table()
        arp = await driver.get_arp_table()
        logs = await driver.get_logs(lines=2)

        assert ifaces[0]["interface"] == "GigabitEthernet0/0"
        assert routes[0]["network"] == "192.168.100.0"
        assert arp[0]["ip_address"] == "192.168.100.1"
        assert logs == [{"line": "Log line 2"}, {"line": "Log line 3"}]
        assert conn.enable.called

    async def test_ping_and_traceroute_parsing(
        self,
        cisco_config: DeviceConfig,
        sample_creds: DeviceCredentials,
    ) -> None:
        def fake_send(command: str, use_textfsm: bool = False):
            if command.startswith("ping "):
                return (
                    "Type escape sequence to abort.\n"
                    "Sending 4, 100-byte ICMP Echos to 8.8.8.8, timeout is 2 seconds:\n"
                    "!!!!\n"
                    "Success rate is 100 percent (4/4), round-trip min/avg/max = 1/2/4 ms\n"
                )
            if command.startswith("traceroute "):
                return (
                    "Tracing the route to 8.8.8.8\n"
                    "  1 192.168.100.254 2 msec 1 msec 1 msec\n"
                    "  2 8.8.8.8 10 msec 11 msec 10 msec\n"
                )
            raise AssertionError(f"Unexpected command: {command}")

        factory, _ = self._mock_factory(fake_send)
        driver = CiscoDriver("cs-edge", cisco_config, sample_creds, connection_factory=factory)

        ping_res = await driver.run_ping("8.8.8.8", count=4, source="Loopback0", vrf="MGMT")
        trace_res = await driver.run_traceroute("8.8.8.8", max_hops=12, vrf="MGMT")

        assert ping_res["success_rate_percent"] == 100
        assert ping_res["sent"] == 4
        assert ping_res["received"] == 4
        assert ping_res["rtt_avg_ms"] == 2
        assert len(trace_res["hops"]) == 2
        assert trace_res["hops"][0]["hop"] == 1

    async def test_error_mapping_and_security_block(
        self,
        cisco_config: DeviceConfig,
        sample_creds: DeviceCredentials,
    ) -> None:
        auth_factory = MagicMock(side_effect=NetmikoAuthenticationException("bad auth"))
        auth_driver = CiscoDriver("cs-edge", cisco_config, sample_creds, connection_factory=auth_factory)
        with pytest.raises(DriverAuthenticationError):
            await auth_driver.get_interfaces()

        timeout_factory = MagicMock(side_effect=NetmikoTimeoutException("timed out"))
        timeout_driver = CiscoDriver("cs-edge", cisco_config, sample_creds, connection_factory=timeout_factory)
        with pytest.raises(DriverTimeoutError):
            await timeout_driver.get_routing_table()

        conn_factory = MagicMock(side_effect=OSError("network unreachable"))
        conn_driver = CiscoDriver("cs-edge", cisco_config, sample_creds, connection_factory=conn_factory)
        with pytest.raises(DriverConnectionError):
            await conn_driver.get_arp_table()

        conn_factory.reset_mock()
        with pytest.raises(SecurityViolationError):
            await conn_driver._run_command("conf t")
        assert not conn_factory.called
