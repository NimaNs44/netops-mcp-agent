"""Device driver package and vendor factory."""

from __future__ import annotations

from netops_mcp.config import ConfigurationError, DeviceConfig, DeviceCredentials
from netops_mcp.drivers.base import (
    BaseDriver,
    DriverAuthenticationError,
    DriverCommandError,
    DriverConnectionError,
    DriverError,
    DriverTimeoutError,
)
from netops_mcp.drivers.cisco import CiscoDriver
from netops_mcp.drivers.mikrotik import MikroTikDriver
from netops_mcp.drivers.mock import MockDriver

_DRIVER_REGISTRY: dict[str, type[BaseDriver]] = {
    "mikrotik": MikroTikDriver,
    "cisco_ios": CiscoDriver,
}


def create_driver(
    device_name: str,
    config: DeviceConfig,
    credentials: DeviceCredentials,
) -> BaseDriver:
    """Instantiate the appropriate read-only driver for a device configuration."""
    driver_cls = _DRIVER_REGISTRY.get(config.vendor)
    if driver_cls is None:
        raise ConfigurationError(f"Unsupported vendor '{config.vendor}' for '{device_name}'.")
    return driver_cls(device_name, config, credentials)


__all__ = [
    "BaseDriver",
    "CiscoDriver",
    "DriverAuthenticationError",
    "DriverCommandError",
    "DriverConnectionError",
    "DriverError",
    "DriverTimeoutError",
    "MikroTikDriver",
    "MockDriver",
    "create_driver",
]
