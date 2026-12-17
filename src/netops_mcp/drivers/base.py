"""Abstract base driver and shared driver exceptions for network devices."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from netops_mcp.config import DeviceConfig, DeviceCredentials


class DriverError(Exception):
    """Base exception raised for all network driver operational errors."""

    def __init__(self, message: str, *, device_name: str = "") -> None:
        self.device_name = device_name
        super().__init__(message)


class DriverConnectionError(DriverError):
    """Raised when the device is unreachable or the transport connection fails."""


class DriverAuthenticationError(DriverError):
    """Raised when device credentials or authorization are rejected."""


class DriverTimeoutError(DriverError):
    """Raised when a device connection or diagnostic command times out."""


class DriverCommandError(DriverError):
    """Raised when a read-only command or API call returns an unexpected error."""


def clamp_int_param(value: int, name: str, minimum: int, maximum: int) -> int:
    """Validate and bound integer parameters before passing them to drivers."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Parameter '{name}' must be an integer.")
    if value < minimum or value > maximum:
        raise ValueError(
            f"Parameter '{name}'={value} must be between {minimum} and {maximum}."
        )
    return value


class BaseDriver(ABC):
    """Abstract read-only driver contract implemented by all device vendors."""

    def __init__(
        self,
        device_name: str,
        config: DeviceConfig,
        credentials: DeviceCredentials,
    ) -> None:
        self.device_name = device_name
        self.config = config
        self.credentials = credentials

    async def __aenter__(self) -> BaseDriver:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def close(self) -> None:
        """Release any open driver transport resources."""

    @abstractmethod
    async def get_interfaces(self) -> list[dict[str, Any]]:
        """Retrieve interface operational status, addressing, and counters."""

    @abstractmethod
    async def get_routing_table(self) -> list[dict[str, Any]]:
        """Retrieve the active IP routing table entries."""

    @abstractmethod
    async def get_arp_table(self) -> list[dict[str, Any]]:
        """Retrieve the IP-to-MAC ARP table entries."""

    @abstractmethod
    async def get_logs(self, lines: int = 50) -> list[dict[str, Any]]:
        """Retrieve the most recent system log entries."""

    @abstractmethod
    async def run_ping(
        self,
        target: str,
        count: int = 4,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        """Run a non-interactive read-only ping test from the device."""

    @abstractmethod
    async def run_traceroute(
        self,
        target: str,
        max_hops: int = 15,
        source: str | None = None,
        vrf: str | None = None,
    ) -> dict[str, Any]:
        """Run a read-only traceroute diagnostic from the device."""
