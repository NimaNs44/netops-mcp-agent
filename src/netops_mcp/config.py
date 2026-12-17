"""Configuration and inventory loading for NetOps MCP Server."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

import yaml
from dotenv import dotenv_values
from pydantic import BaseModel, Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

VendorType = Literal["mikrotik", "cisco_ios"]
ProtocolType = Literal["http", "https"]


class ConfigurationError(Exception):
    """Raised when inventory or environment configuration is invalid or incomplete."""


class Settings(BaseSettings):
    """Global application settings loaded from environment variables and .env."""

    model_config = SettingsConfigDict(
        env_prefix="NETOPS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    inventory_path: Path = Field(default=Path("inventory.yaml"))
    default_timeout: float = Field(default=15.0, gt=0, le=120)


class DeviceCredentials(BaseModel):
    """Resolved credentials for connecting to a network device."""

    username: str = Field(min_length=1)
    password: SecretStr
    secret: SecretStr | None = None


class DeviceConfig(BaseModel):
    """Configuration schema for a single managed network device."""

    vendor: VendorType
    host: str = Field(min_length=1)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: ProtocolType = "https"
    verify_ssl: bool = True
    username_env: str = Field(min_length=1)
    password_env: str = Field(min_length=1)
    secret_env: str | None = None
    timeout: float = Field(default=15.0, gt=0, le=120)
    description: str = ""

    @field_validator("host", "username_env", "password_env")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Value must not be empty or whitespace")
        return stripped

    @field_validator("secret_env")
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None

    @model_validator(mode="after")
    def _apply_default_port(self) -> DeviceConfig:
        if self.port is None:
            if self.vendor == "cisco_ios":
                self.port = 22
            elif self.protocol == "http":
                self.port = 80
            else:
                self.port = 443
        return self

    def resolve_credentials(self, env_map: Mapping[str, str] | None = None) -> DeviceCredentials:
        """Resolve username, password, and optional enable secret from environment."""
        source = env_map if env_map is not None else os.environ

        username = source.get(self.username_env, "").strip()
        if not username:
            raise ConfigurationError(
                f"Missing required environment variable '{self.username_env}' for device host '{self.host}'."
            )

        password = source.get(self.password_env, "")
        if not password:
            raise ConfigurationError(
                f"Missing required environment variable '{self.password_env}' for device host '{self.host}'."
            )

        secret: SecretStr | None = None
        if self.secret_env:
            raw_secret = source.get(self.secret_env, "")
            if raw_secret:
                secret = SecretStr(raw_secret)

        return DeviceCredentials(
            username=username,
            password=SecretStr(password),
            secret=secret,
        )


class InventoryConfig(BaseModel):
    """Top-level inventory structure containing named network devices."""

    devices: dict[str, DeviceConfig] = Field(default_factory=dict)

    def get_device(self, device_name: str) -> DeviceConfig:
        """Return device configuration by name or raise ConfigurationError."""
        if device_name not in self.devices:
            available = ", ".join(sorted(self.devices)) or "<none>"
            raise ConfigurationError(
                f"Unknown device '{device_name}'. Available devices: {available}."
            )
        return self.devices[device_name]


def load_env_map(env_file: Path | str | None = Path(".env")) -> dict[str, str]:
    """Load environment variables from .env (if present) merged with os.environ.

    Process environment variables take precedence over entries in the .env file.
    """
    merged: dict[str, str] = {}
    if env_file is not None:
        env_path = Path(env_file)
        if env_path.is_file():
            for key, value in dotenv_values(env_path).items():
                if key and value is not None:
                    merged[key] = value
    merged.update(os.environ)
    return merged


def load_inventory(inventory_path: Path | str) -> InventoryConfig:
    """Load and validate device inventory from a YAML file."""
    path = Path(inventory_path)
    if not path.is_file():
        raise ConfigurationError(f"Inventory file not found: {path}")

    try:
        raw_content = path.read_text(encoding="utf-8")
        parsed = yaml.safe_load(raw_content)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"Failed to read inventory YAML '{path}': {exc}") from exc

    if parsed is None:
        parsed = {}
    if not isinstance(parsed, dict):
        raise ConfigurationError(f"Inventory file '{path}' must define a YAML mapping.")

    try:
        return InventoryConfig.model_validate(parsed)
    except ValidationError as exc:
        raise ConfigurationError(f"Invalid inventory schema in '{path}': {exc}") from exc
