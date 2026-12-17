"""Strict read-only command and REST endpoint validation layer."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)
_IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9._:/-]{1,64}$")
_VRF_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")

_FORBIDDEN_CLI_CHARS = frozenset({";", "&", ">", "<", "`", "$", "(", ")", "{", "}"})
_FORBIDDEN_URL_SCHEMES = (
    "flash:",
    "nvram:",
    "disk0:",
    "disk1:",
    "bootflash:",
    "tftp:",
    "ftp:",
    "http:",
    "https:",
    "scp:",
    "sftp:",
    "rcp:",
)

ALLOWED_CISCO_PIPE_FILTERS = frozenset({"include", "exclude", "begin", "section", "count"})
DENIED_CISCO_TOKENS = frozenset(
    {
        "configure",
        "conf",
        "config",
        "write",
        "erase",
        "reload",
        "reboot",
        "shutdown",
        "delete",
        "copy",
        "move",
        "rename",
        "mkdir",
        "rmdir",
        "format",
        "install",
        "debug",
        "undebug",
        "clear",
        "tclsh",
        "kron",
        "archive",
        "file",
        "redirect",
        "tee",
        "append",
        "set",
        "no",
    }
)

ALLOWED_MIKROTIK_GET_ENDPOINTS = frozenset(
    {
        "/rest/interface",
        "/rest/interface/vlan",
        "/rest/interface/bridge",
        "/rest/interface/bridge/port",
        "/rest/interface/ethernet",
        "/rest/ip/address",
        "/rest/ip/route",
        "/rest/ip/arp",
        "/rest/ip/dns",
        "/rest/ip/neighbor",
        "/rest/ip/firewall/filter",
        "/rest/ip/firewall/nat",
        "/rest/ip/pool",
        "/rest/ip/dhcp-server",
        "/rest/ip/dhcp-server/lease",
        "/rest/routing/bgp/connection",
        "/rest/routing/ospf/instance",
        "/rest/routing/ospf/neighbor",
        "/rest/log",
        "/rest/system/resource",
        "/rest/system/identity",
        "/rest/system/health",
        "/rest/system/clock",
    }
)

ALLOWED_MIKROTIK_POST_ENDPOINTS = frozenset(
    {
        "/rest/ping",
        "/rest/tool/traceroute",
    }
)

_FORBIDDEN_MIKROTIK_SEGMENTS = frozenset(
    {
        "add",
        "set",
        "remove",
        "enable",
        "disable",
        "delete",
        "reboot",
        "shutdown",
        "reset",
        "reset-configuration",
        "import",
        "export",
        "backup",
        "restore",
        "fetch",
        "upgrade",
        "install",
        "uninstall",
    }
)

_MIKROTIK_PING_ALLOWED_KEYS = frozenset(
    {"address", "count", "interval", "size", "src-address", "interface", "routing-table", "vrf"}
)
_MIKROTIK_TRACEROUTE_ALLOWED_KEYS = frozenset(
    {
        "address",
        "count",
        "src-address",
        "interface",
        "routing-table",
        "vrf",
        "max-hops",
        "size",
        "timeout",
        "use-dns",
    }
)


class SecurityViolationError(Exception):
    """Raised when a command or API call violates the strict read-only policy."""


def _reject_control_chars(value: str, label: str) -> None:
    for ch in value:
        if ord(ch) < 32 or ord(ch) == 127:
            raise SecurityViolationError(f"{label} contains forbidden control characters.")


def validate_target_host(target: str) -> str:
    """Validate a ping/traceroute destination as an IPv4/IPv6 address or RFC-1123 hostname."""
    if not isinstance(target, str):
        raise SecurityViolationError("Target host must be a string.")
    _reject_control_chars(target, "Target host")
    cleaned = target.strip()
    if not cleaned or cleaned.startswith("-"):
        raise SecurityViolationError("Invalid or empty target host.")
    if any(ch.isspace() or ch in _FORBIDDEN_CLI_CHARS for ch in cleaned):
        raise SecurityViolationError(f"Target host '{cleaned}' contains forbidden characters.")

    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    if _HOSTNAME_RE.fullmatch(cleaned):
        return cleaned

    raise SecurityViolationError(f"Target host '{cleaned}' is not a valid IP address or hostname.")


def _validate_int_range(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool):
        raise SecurityViolationError(f"Parameter '{name}' must be an integer.")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise SecurityViolationError(f"Parameter '{name}' must be an integer.") from exc
    if parsed < minimum or parsed > maximum:
        raise SecurityViolationError(
            f"Parameter '{name}'={parsed} is out of allowed range [{minimum}, {maximum}]."
        )
    return parsed


def _validate_cisco_ping(tokens: list[str]) -> None:
    idx = 1
    if idx < len(tokens) and tokens[idx].lower() in {"ip", "ipv6"}:
        idx += 1
    if idx < len(tokens) and tokens[idx].lower() == "vrf":
        idx += 1
        if idx >= len(tokens) or not _VRF_NAME_RE.fullmatch(tokens[idx]):
            raise SecurityViolationError("Cisco ping 'vrf' option requires a valid VRF name.")
        idx += 1

    if idx >= len(tokens):
        raise SecurityViolationError("Cisco ping requires an explicit target host.")

    validate_target_host(tokens[idx])
    idx += 1

    while idx < len(tokens):
        opt = tokens[idx].lower()
        if opt in {"repeat", "size", "timeout"}:
            if idx + 1 >= len(tokens):
                raise SecurityViolationError(f"Cisco ping option '{opt}' requires a value.")
            bounds = {"repeat": (1, 20), "size": (36, 1500), "timeout": (1, 10)}[opt]
            _validate_int_range(tokens[idx + 1], opt, *bounds)
            idx += 2
        elif opt == "source":
            if idx + 1 >= len(tokens) or not _IFACE_NAME_RE.fullmatch(tokens[idx + 1]):
                raise SecurityViolationError("Cisco ping 'source' requires a valid interface or IP.")
            idx += 2
        elif opt == "df-bit":
            idx += 1
        else:
            raise SecurityViolationError(f"Unsupported or unsafe Cisco ping option '{tokens[idx]}'.")


def _validate_cisco_traceroute(tokens: list[str]) -> None:
    idx = 1
    if idx < len(tokens) and tokens[idx].lower() in {"ip", "ipv6"}:
        idx += 1
    if idx < len(tokens) and tokens[idx].lower() == "vrf":
        idx += 1
        if idx >= len(tokens) or not _VRF_NAME_RE.fullmatch(tokens[idx]):
            raise SecurityViolationError("Cisco traceroute 'vrf' option requires a valid VRF name.")
        idx += 1

    if idx >= len(tokens):
        raise SecurityViolationError("Cisco traceroute requires an explicit target host.")

    validate_target_host(tokens[idx])
    idx += 1

    while idx < len(tokens):
        opt = tokens[idx].lower()
        if opt in {"timeout", "probe"}:
            if idx + 1 >= len(tokens):
                raise SecurityViolationError(f"Cisco traceroute option '{opt}' requires a value.")
            bounds = {"timeout": (1, 10), "probe": (1, 5)}[opt]
            _validate_int_range(tokens[idx + 1], opt, *bounds)
            idx += 2
        elif opt == "ttl":
            if idx + 2 >= len(tokens):
                raise SecurityViolationError(
                    "Cisco traceroute 'ttl' requires minimum and maximum hop values."
                )
            min_ttl = _validate_int_range(tokens[idx + 1], "ttl_min", 1, 64)
            max_ttl = _validate_int_range(tokens[idx + 2], "ttl_max", 1, 64)
            if min_ttl > max_ttl:
                raise SecurityViolationError("Cisco traceroute min TTL cannot exceed max TTL.")
            idx += 3
        elif opt == "source":
            if idx + 1 >= len(tokens) or not _IFACE_NAME_RE.fullmatch(tokens[idx + 1]):
                raise SecurityViolationError(
                    "Cisco traceroute 'source' requires a valid interface or IP."
                )
            idx += 2
        elif opt == "numeric":
            idx += 1
        else:
            raise SecurityViolationError(
                f"Unsupported or unsafe Cisco traceroute option '{tokens[idx]}'."
            )


def validate_cisco_command(command: str) -> str:
    """Validate that a Cisco IOS CLI command is strictly read-only.

    Allows only ``show <subcommand>`` (with optional safe pipe filters such as
    ``include``/``exclude``/``begin``/``section``/``count``) and non-interactive
    ``ping`` / ``traceroute`` commands with validated parameters.
    """
    if not isinstance(command, str):
        raise SecurityViolationError("Cisco command must be a string.")
    _reject_control_chars(command, "Cisco command")

    stripped = command.strip()
    if not stripped:
        raise SecurityViolationError("Cisco command must not be empty.")

    if any(ch in _FORBIDDEN_CLI_CHARS for ch in stripped):
        raise SecurityViolationError("Cisco command contains forbidden shell/CLI metacharacters.")

    segments = stripped.split("|")
    main_raw = segments[0].strip()
    if not main_raw:
        raise SecurityViolationError("Cisco command cannot start with a pipe.")

    pipe_segments: list[str] = []
    for raw_pipe in segments[1:]:
        pipe_clean = " ".join(raw_pipe.strip().split())
        if not pipe_clean:
            raise SecurityViolationError("Empty pipe segment in Cisco command.")
        pipe_head = pipe_clean.split(" ", 1)[0].lower()
        if pipe_head not in ALLOWED_CISCO_PIPE_FILTERS:
            raise SecurityViolationError(
                f"Cisco output modifier '| {pipe_head}' is not in the read-only allowlist."
            )
        lowered_pipe = pipe_clean.lower()
        if any(scheme in lowered_pipe for scheme in _FORBIDDEN_URL_SCHEMES):
            raise SecurityViolationError("Filesystem or remote URL schemes are forbidden in pipes.")
        pipe_segments.append(pipe_clean)

    tokens = main_raw.split()
    verb = tokens[0].lower()
    if verb not in {"show", "ping", "traceroute"}:
        raise SecurityViolationError(
            f"Cisco command '{tokens[0]}' is blocked. Only 'show', 'ping', and 'traceroute' are allowed."
        )

    lowered_tokens = [tok.lower() for tok in tokens]
    for tok in lowered_tokens[1:]:
        if tok in DENIED_CISCO_TOKENS:
            raise SecurityViolationError(
                f"Cisco command contains forbidden keyword '{tok}'."
            )
        if any(scheme in tok for scheme in _FORBIDDEN_URL_SCHEMES):
            raise SecurityViolationError(
                f"Cisco command contains forbidden filesystem/URL reference '{tok}'."
            )

    if verb == "show":
        if len(tokens) < 2:
            raise SecurityViolationError("Bare 'show' command requires a specific subcommand.")
    elif verb == "ping":
        if pipe_segments:
            raise SecurityViolationError("Pipes are not permitted on Cisco ping commands.")
        _validate_cisco_ping(tokens)
    elif verb == "traceroute":
        if pipe_segments:
            raise SecurityViolationError("Pipes are not permitted on Cisco traceroute commands.")
        _validate_cisco_traceroute(tokens)

    normalized_main = " ".join(tokens)
    if pipe_segments:
        return f"{normalized_main} | {' | '.join(pipe_segments)}"
    return normalized_main


def _validate_mikrotik_payload(endpoint: str, payload: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise SecurityViolationError(
            f"MikroTik POST '{endpoint}' requires a dictionary payload."
        )

    allowed_keys = (
        _MIKROTIK_PING_ALLOWED_KEYS
        if endpoint == "/rest/ping"
        else _MIKROTIK_TRACEROUTE_ALLOWED_KEYS
    )
    unknown_keys = set(payload.keys()) - allowed_keys
    if unknown_keys:
        raise SecurityViolationError(
            f"MikroTik POST '{endpoint}' received disallowed payload keys: {sorted(unknown_keys)}."
        )

    if "address" not in payload:
        raise SecurityViolationError(f"MikroTik POST '{endpoint}' requires 'address' in payload.")

    cleaned: dict[str, Any] = dict(payload)
    cleaned["address"] = validate_target_host(str(cleaned["address"]))

    if "count" in cleaned:
        max_count = 20 if endpoint == "/rest/ping" else 10
        cleaned["count"] = _validate_int_range(cleaned["count"], "count", 1, max_count)

    if "max-hops" in cleaned:
        cleaned["max-hops"] = _validate_int_range(cleaned["max-hops"], "max-hops", 1, 64)

    if "size" in cleaned:
        cleaned["size"] = _validate_int_range(cleaned["size"], "size", 28, 1500)

    if "src-address" in cleaned:
        cleaned["src-address"] = validate_target_host(str(cleaned["src-address"]))

    if "interface" in cleaned:
        iface = str(cleaned["interface"]).strip()
        if not _IFACE_NAME_RE.fullmatch(iface):
            raise SecurityViolationError("Invalid interface name in MikroTik payload.")
        cleaned["interface"] = iface

    for vrf_key in ("vrf", "routing-table"):
        if vrf_key in cleaned:
            vrf_val = str(cleaned[vrf_key]).strip()
            if not _VRF_NAME_RE.fullmatch(vrf_val):
                raise SecurityViolationError(f"Invalid '{vrf_key}' value in MikroTik payload.")
            cleaned[vrf_key] = vrf_val

    return cleaned


def validate_mikrotik_request(
    method: str,
    endpoint: str,
    payload: dict[str, Any] | None = None,
) -> tuple[str, str, dict[str, Any] | None]:
    """Validate that a MikroTik RouterOS v7 REST API request is strictly read-only.

    Only allowlisted ``GET`` endpoints and diagnostic ``POST`` endpoints
    (``/rest/ping`` and ``/rest/tool/traceroute``) are permitted.
    """
    if not isinstance(method, str) or not isinstance(endpoint, str):
        raise SecurityViolationError("HTTP method and endpoint must be strings.")

    _reject_control_chars(method, "HTTP method")
    _reject_control_chars(endpoint, "MikroTik endpoint")

    norm_method = method.strip().upper()
    if norm_method not in {"GET", "POST"}:
        raise SecurityViolationError(
            f"HTTP method '{norm_method}' is blocked. Only GET and safe diagnostic POST are allowed."
        )

    raw_ep = endpoint.strip()
    if not raw_ep or any(ch.isspace() for ch in raw_ep):
        raise SecurityViolationError("MikroTik endpoint must not be empty or contain spaces.")
    if "\\" in raw_ep or "?" in raw_ep or "#" in raw_ep or "%" in raw_ep or ".." in raw_ep:
        raise SecurityViolationError(
            f"MikroTik endpoint '{raw_ep}' contains forbidden path characters."
        )

    norm_ep = "/" + raw_ep.strip("/")
    norm_ep_lower = norm_ep.lower()

    if not norm_ep_lower.startswith("/rest/"):
        raise SecurityViolationError(
            f"MikroTik endpoint '{norm_ep}' must target an allowlisted '/rest/...' path."
        )

    segments = [seg for seg in norm_ep_lower.split("/") if seg]
    for seg in segments:
        if seg in _FORBIDDEN_MIKROTIK_SEGMENTS:
            raise SecurityViolationError(
                f"MikroTik endpoint '{norm_ep}' contains forbidden segment '{seg}'."
            )

    if norm_method == "GET":
        if payload is not None:
            raise SecurityViolationError("GET requests must not include a JSON body payload.")
        if norm_ep_lower not in ALLOWED_MIKROTIK_GET_ENDPOINTS:
            raise SecurityViolationError(
                f"MikroTik GET endpoint '{norm_ep}' is not in the read-only allowlist."
            )
        return norm_method, norm_ep_lower, None

    if norm_ep_lower not in ALLOWED_MIKROTIK_POST_ENDPOINTS:
        raise SecurityViolationError(
            f"MikroTik POST endpoint '{norm_ep}' is blocked. Only diagnostic ping/traceroute POSTs are allowed."
        )

    validated_payload = _validate_mikrotik_payload(norm_ep_lower, payload)
    return norm_method, norm_ep_lower, validated_payload
