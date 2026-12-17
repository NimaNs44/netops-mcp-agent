# NetOps Read-Only MCP Server (`netops-mcp-agent`)

[نسخه فارسی (Persian README)](README.fa.md)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP SDK](https://img.shields.io/badge/MCP-stdio%20Server-10B981)](https://modelcontextprotocol.io/)
[![Read-Only](https://img.shields.io/badge/Security-Strict%20Read--Only-EF4444)](#two-layer-security-model)
[![Tests](https://img.shields.io/badge/Tested%20with-pytest%20%26%20respx-0A9EDC)](#running-tests)

**NetOps Read-Only MCP Server** is a production-minded [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server in Python that lets AI assistants (Claude Desktop, Cursor, OpenCode) inspect and troubleshoot **MikroTik RouterOS v7** (via REST API) and **Cisco IOS** (via Netmiko/SSH + TextFSM) devices in **strict read-only mode**. It gives network engineers instant, structured visibility into interfaces, routing tables, ARP caches, logs, ping, and traceroute—while enforcing hard pre-execution guardrails so an LLM can never alter router configuration or disrupt production traffic.

---

## Architecture

```mermaid
flowchart LR
    Client["AI Client<br/>(Claude Desktop / Cursor / OpenCode)"] <-->|"MCP JSON-RPC (stdio)"| Server["MCPServer<br/>(src/netops_mcp/server.py)"]

    Server -->|"Load inventory & .env secrets"| Config["Config Loader<br/>(config.py)"]
    Server -->|"Vendor dispatch / --mock"| Drivers["Drivers<br/>(MikroTikDriver / CiscoDriver / MockDriver)"]

    Drivers -->|"Pre-flight validation"| Security["Security Allowlist<br/>(security.py)"]

    Security -->|"HTTPS/HTTP REST API<br/>(GET + diagnostic ping/traceroute)"| MikroTik["MikroTik RouterOS v7<br/>(GNS3 / Lab)"]
    Security -->|"SSH + TextFSM JSON<br/>(show + bounded ping/traceroute)"| Cisco["Cisco IOS<br/>(GNS3 / Lab)"]
```

---

## Two-Layer Security Model

To eliminate the risk of unintended configuration changes by an AI model, security is enforced across **two independent layers**:

### Layer 1 — Device-Side Read-Only RBAC (Outer Boundary)
- **MikroTik RouterOS v7:** Uses a dedicated non-privileged group (`policy=read,test,rest-api`) without `write`, `policy`, or `reboot` permissions—allowing state inspection and ICMP diagnostics (`test`) while the router itself rejects any configuration mutation.
- **Cisco IOS:** Connects using a restricted read-only user / parser view limited to diagnostic `show`, `ping`, and `traceroute` commands.

### Layer 2 — Application-Side Allowlist & Read-Only Tools (Inner Boundary)
- **MikroTik REST Validation (`validate_mikrotik_request`):**
  - Permits only explicitly allowlisted `GET` endpoints (`/rest/interface`, `/rest/ip/route`, `/rest/ip/arp`, `/rest/log`, `/rest/system/resource`, etc.) and two bounded diagnostic `POST` endpoints (`/rest/ping`, `/rest/tool/traceroute`).
  - Blocks `PUT`, `PATCH`, `DELETE`, mutating paths (`/rest/system/reboot`, `/rest/interface/set`, `/rest/ip/route/add`), path traversal (`..`, `%2e`), and unapproved `POST` calls with `SecurityViolationError` **before any HTTP packet leaves the server**.
- **Cisco CLI Validation (`validate_cisco_command`):**
  - Permits only `show <subcommand>` (with safe read-only pipe filters: `include`, `exclude`, `begin`, `section`, `count`) and non-interactive `ping` / `traceroute` with validated targets and bounded counts/TTLs.
  - Blocks `configure terminal`, `conf t`, `write`, `erase`, `reload`, `delete`, `copy`, `shutdown`, `no ...`, shell metacharacters (`;`, `&`, `>`, `<`, `\n`), pipe redirections (`| redirect`, `| tee`), and filesystem URLs (`flash:`, `tftp:`).
- **MCP Metadata & Secret Isolation:**
  - Every tool is annotated with `ToolAnnotations(read_only_hint=True, destructive_hint=False)`.
  - `inventory.yaml` references environment variable names only; secrets live in `.env` (git-ignored) and are wrapped in Pydantic `SecretStr`.

---

## Exposed MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `list_devices` | Lists configured devices from `inventory.yaml` (never exposes passwords or secrets) |
| `get_interfaces` | Returns interface operational state, link/protocol status, MTU, MAC, and traffic counters |
| `get_routing_table` | Returns active static, connected, and dynamic (OSPF/BGP) IP routes |
| `get_arp_table` | Returns IP-to-MAC ARP entries for L2 troubleshooting |
| `get_logs` | Returns the most recent system log entries (`1`–`500` lines, default `50`) |
| `run_ping` | Runs a bounded non-interactive ping (`count` `1`–`20`, optional `source` / `vrf`) |
| `run_traceroute` | Runs a bounded traceroute (`max_hops` `1`–`64`, optional `source` / `vrf`) |

---

## Quick Start

### 1. Clone & Install with `uv`

```bash
git clone https://github.com/<your-username>/netops-mcp-agent.git
cd netops-mcp-agent
uv sync --python 3.12
```

### 2. Try Instant `--mock` Mode (No Routers Required)

Want to test the MCP server or demo it immediately without GNS3 running? Launch it in `--mock` mode with built-in simulated MikroTik & Cisco devices (still enforcing the full read-only security layer):

```bash
uv run netops-mcp --mock
```

### 3. Configure for a Live Lab (GNS3 / Real Routers)

Copy the example templates and fill in your router management IPs and read-only credentials:

```bash
# Linux / macOS
cp .env.example .env
cp inventory.example.yaml inventory.yaml
```

```powershell
# Windows PowerShell
Copy-Item .env.example .env
Copy-Item inventory.example.yaml inventory.yaml
```

#### Router Preparation in GNS3
- **MikroTik CHR (RouterOS v7+):**
  ```rsc
  /ip service enable www-ssl
  # Or for HTTP-only lab testing (match protocol: http in inventory.yaml):
  /ip service enable www
  # Dedicated read-only + diagnostic group (read alone lacks `test` for ping/traceroute):
  /user group add name=netops-ro policy=read,test,rest-api
  /user add name=netops_ro password=STRONG_PASSWORD group=netops-ro
  ```
- **Cisco IOS / IOSv:**
  - Enable SSH v2 (`ip ssh version 2`, `transport input ssh` on `line vty 0 4`).
  - Create a dedicated read-only / limited-privilege account (`username netops_ro privilege 1 secret ...` or parser view).

---

## Connecting to AI Clients

> Replace `/path/to/netops-mcp-agent` with your local clone path (on Windows, e.g. `C:\\path\\to\\netops-mcp-agent`). Append `"--mock"` to `"args"` if you want to run without live routers.

### Claude Desktop (`claude_desktop_config.json`)

- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "netops-readonly": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/netops-mcp-agent",
        "run",
        "netops-mcp"
      ]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "netops-readonly": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/netops-mcp-agent",
        "run",
        "netops-mcp"
      ]
    }
  }
}
```

### OpenCode (`opencode.json`)

Copy [opencode.example.json](opencode.example.json) to `opencode.json` (git-ignored) and set your preferred LLM provider/model:

```powershell
Copy-Item opencode.example.json opencode.json
```

---

## Example Troubleshooting Workflow

Once connected (live GNS3 lab or `--mock` mode), try asking your AI assistant:

> *"Check `mikrotik-core` and `cisco-edge` and tell me why VLAN 20 cannot reach `8.8.8.8`."*

The assistant will call `list_devices`, `get_interfaces`, `get_routing_table`, `get_arp_table`, `get_logs`, and `run_ping` / `run_traceroute`, pinpointing down interfaces or missing routes and returning structured diagnostics without ever touching device configuration.

---

## Running Tests

Full unit test coverage using `pytest`, `respx` (HTTP mocking for RouterOS REST API), and `unittest.mock` (Netmiko SSH mocking):

```bash
uv run pytest -v
```

---

## Project Structure

```text
netops-mcp-agent/
├── src/
│   └── netops_mcp/
│       ├── __init__.py
│       ├── config.py          # Pydantic YAML inventory & .env credential loader
│       ├── security.py        # Strict pre-execution read-only allowlist
│       ├── server.py          # MCPServer (stdio) tools, error mapping & --mock CLI
│       └── drivers/
│           ├── __init__.py    # Driver exports & vendor factory
│           ├── base.py        # Abstract BaseDriver & exception hierarchy
│           ├── mikrotik.py    # Async RouterOS v7 REST API driver (httpx)
│           ├── cisco.py       # Cisco IOS SSH driver (Netmiko + TextFSM)
│           └── mock.py        # Simulated driver for --mock mode
├── tests/
│   ├── test_security.py       # Allowlist & config loader tests
│   ├── test_drivers.py        # Mocked MikroTik (respx) & Cisco driver tests
│   └── test_server.py         # MCPServer tools, error handling & --mock tests
├── inventory.example.yaml
├── opencode.example.json
├── .env.example
├── pyproject.toml
├── README.md
└── README.fa.md
```
