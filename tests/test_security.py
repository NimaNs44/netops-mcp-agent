"""Unit tests for the configuration loader and strict read-only security layer."""

from __future__ import annotations

from pathlib import Path

import pytest

from netops_mcp.config import ConfigurationError, load_env_map, load_inventory
from netops_mcp.security import (
    SecurityViolationError,
    validate_cisco_command,
    validate_mikrotik_request,
    validate_target_host,
)


class TestCiscoSecurityValidation:
    """Verify Cisco IOS CLI allowlist enforcement."""

    @pytest.mark.parametrize(
        ("command", "expected"),
        [
            ("show ip interface brief", "show ip interface brief"),
            ("  show   ip   route  ", "show ip route"),
            ("show ip arp | include 192.168.100", "show ip arp | include 192.168.100"),
            ("show logging | section Line", "show logging | section Line"),
            ("ping 8.8.8.8", "ping 8.8.8.8"),
            ("ping ip 8.8.8.8 repeat 4 timeout 2", "ping ip 8.8.8.8 repeat 4 timeout 2"),
            ("ping vrf MGMT 10.0.0.1 source Loopback0", "ping vrf MGMT 10.0.0.1 source Loopback0"),
            ("traceroute 8.8.8.8 numeric", "traceroute 8.8.8.8 numeric"),
            ("traceroute vrf CORP 1.1.1.1 ttl 1 15", "traceroute vrf CORP 1.1.1.1 ttl 1 15"),
        ],
    )
    def test_allowed_cisco_commands(self, command: str, expected: str) -> None:
        assert validate_cisco_command(command) == expected

    @pytest.mark.parametrize(
        "dangerous_command",
        [
            "",
            "   ",
            "configure terminal",
            "conf t",
            "write memory",
            "write erase",
            "erase startup-config",
            "reload",
            "delete flash:vlan.dat",
            "copy running-config startup-config",
            "shutdown",
            "no shutdown",
            "interface GigabitEthernet0/0",
            "ip route 0.0.0.0 0.0.0.0 10.0.0.1",
            "debug ip packet",
            "clear ip route *",
            "tclsh",
            "show",
            "show ip route\nconf t",
            "show ip route; reload",
            "show version && reload",
            "show running-config > flash:leak.txt",
            "show running-config | redirect tftp://10.0.0.5/cfg",
            "show running-config | tee flash:cfg.txt",
            "show tech-support file flash:tech.txt",
            "ping",
            "ping 8.8.8.8 repeat 999",
            "ping 8.8.8.8; reload",
            "traceroute",
            "traceroute 8.8.8.8 ttl 1 999",
            "traceroute 8.8.8.8 ttl 15",
        ],
    )
    def test_blocked_cisco_commands(self, dangerous_command: str) -> None:
        with pytest.raises(SecurityViolationError):
            validate_cisco_command(dangerous_command)


class TestMikroTikSecurityValidation:
    """Verify MikroTik RouterOS v7 REST API allowlist enforcement."""

    @pytest.mark.parametrize(
        ("method", "endpoint", "payload"),
        [
            ("GET", "/rest/interface", None),
            ("get", "rest/ip/route/", None),
            ("GET", "/rest/ip/arp", None),
            ("GET", "/rest/log", None),
            ("GET", "/rest/system/resource", None),
            ("POST", "/rest/ping", {"address": "8.8.8.8", "count": 4}),
            ("POST", "/rest/tool/traceroute", {"address": "1.1.1.1", "max-hops": 15}),
        ],
    )
    def test_allowed_mikrotik_requests(
        self,
        method: str,
        endpoint: str,
        payload: dict | None,
    ) -> None:
        norm_method, norm_ep, norm_payload = validate_mikrotik_request(method, endpoint, payload)
        assert norm_method in {"GET", "POST"}
        assert norm_ep.startswith("/rest/")
        if norm_method == "POST":
            assert norm_payload is not None
        else:
            assert norm_payload is None

    @pytest.mark.parametrize(
        ("method", "endpoint", "payload"),
        [
            ("POST", "/rest/system/reboot", {}),
            ("POST", "/rest/system/shutdown", {}),
            ("POST", "/rest/system/reset-configuration", {}),
            ("POST", "/rest/interface/disable", {"numbers": "ether1"}),
            ("POST", "/rest/interface/set", {"numbers": "ether1", "disabled": "true"}),
            ("POST", "/rest/ip/route/add", {"dst-address": "0.0.0.0/0", "gateway": "10.0.0.1"}),
            ("PUT", "/rest/ip/address", {"address": "10.0.0.1/24"}),
            ("PATCH", "/rest/interface/ether1", {"comment": "hacked"}),
            ("DELETE", "/rest/ip/route/*1", None),
            ("GET", "/rest/system/reboot", None),
            ("GET", "/rest/user", None),
            ("GET", "/rest/interface?foo=bar", None),
            ("GET", "/rest/interface/../system/reboot", None),
            ("GET", "/rest/interface/%2e%2e/system/reboot", None),
            ("GET", "/rest/interface", {"unexpected": "body"}),
            ("POST", "/rest/ping", None),
            ("POST", "/rest/ping", {"address": "8.8.8.8", "count": 100}),
            ("POST", "/rest/ping", {"address": "8.8.8.8; reboot"}),
            ("POST", "/rest/ping", {"address": "8.8.8.8", "script": ":put hi"}),
            ("POST", "/rest/tool/traceroute", {"address": "1.1.1.1", "max-hops": 200}),
        ],
    )
    def test_blocked_mikrotik_requests(
        self,
        method: str,
        endpoint: str,
        payload: dict | None,
    ) -> None:
        with pytest.raises(SecurityViolationError):
            validate_mikrotik_request(method, endpoint, payload)


class TestTargetHostValidation:
    """Verify host/IP validation helper."""

    @pytest.mark.parametrize("valid_target", ["8.8.8.8", "2001:4860:4860::8888", "dns.google"])
    def test_valid_targets(self, valid_target: str) -> None:
        assert validate_target_host(valid_target) == valid_target

    @pytest.mark.parametrize("invalid_target", ["", "-c", "8.8.8.8;ls", "bad host", "a" * 300])
    def test_invalid_targets(self, invalid_target: str) -> None:
        with pytest.raises(SecurityViolationError):
            validate_target_host(invalid_target)


class TestConfigLoading:
    """Verify YAML inventory and environment credential resolution."""

    def test_load_inventory_and_resolve_credentials(self, tmp_path: Path) -> None:
        inv_file = tmp_path / "inventory.yaml"
        inv_file.write_text(
            """
devices:
  mk1:
    vendor: mikrotik
    host: 192.168.100.1
    protocol: http
    username_env: MK_USER
    password_env: MK_PASS
  cs1:
    vendor: cisco_ios
    host: 192.168.100.2
    username_env: CS_USER
    password_env: CS_PASS
    secret_env: CS_SECRET
""",
            encoding="utf-8",
        )
        env_file = tmp_path / ".env"
        env_file.write_text(
            "MK_USER=ro_user\nMK_PASS=ro_pass\nCS_USER=cisco_ro\nCS_PASS=cisco_pw\n",
            encoding="utf-8",
        )

        inventory = load_inventory(inv_file)
        env_map = load_env_map(env_file)

        mk1 = inventory.get_device("mk1")
        assert mk1.port == 80
        mk_creds = mk1.resolve_credentials(env_map)
        assert mk_creds.username == "ro_user"
        assert mk_creds.password.get_secret_value() == "ro_pass"

        cs1 = inventory.get_device("cs1")
        assert cs1.port == 22
        cs_creds = cs1.resolve_credentials(env_map)
        assert cs_creds.secret is None

    def test_missing_device_or_secret_raises_configuration_error(self, tmp_path: Path) -> None:
        inv_file = tmp_path / "inventory.yaml"
        inv_file.write_text(
            """
devices:
  mk1:
    vendor: mikrotik
    host: 192.168.100.1
    username_env: MISSING_USER
    password_env: MISSING_PASS
""",
            encoding="utf-8",
        )
        inventory = load_inventory(inv_file)

        with pytest.raises(ConfigurationError):
            inventory.get_device("nonexistent")

        with pytest.raises(ConfigurationError):
            inventory.get_device("mk1").resolve_credentials({})
