<div dir="rtl">

# سرور MCP عیب‌یابی شبکه فقط-خواندنی (`netops-mcp-agent`)

[English README](README.md)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP SDK](https://img.shields.io/badge/MCP-stdio%20Server-10B981)](https://modelcontextprotocol.io/)
[![Read-Only](https://img.shields.io/badge/Security-Strict%20Read--Only-EF4444)](#مدل-امنیتی-دو-لایه)
[![Tests](https://img.shields.io/badge/Tested%20with-pytest%20%26%20respx-0A9EDC)](#اجرای-تست‌ها)

**سرور MCP عیب‌یابی شبکه فقط-خواندنی (`netops-mcp-agent`)** یک سرور مبتنی بر پروتکل [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) به زبان پایتون است که به دستیارهای هوش مصنوعی (Claude Desktop، Cursor و OpenCode) امکان می‌دهد وضعیت روترهای **MikroTik RouterOS v7** (از طریق REST API) و **Cisco IOS** (از طریق Netmiko/SSH و TextFSM) را به‌صورت **سخت‌گیرانه فقط-خواندنی (Read-Only)** بررسی و عیب‌یابی کنند. این ابزار دید فوری و ساختاریافته به اینترفیس‌ها، جدول مسیریابی، جدول ARP، لاگ‌ها، Ping و Traceroute فراهم می‌کند و با قوانین امنیتی پیش‌ازاجرا، اجازه هیچ‌گونه تغییر کانفیگ یا اختلال در شبکه را به مدل هوش مصنوعی نمی‌دهد.

---

## معماری (Architecture)

</div>

```mermaid
flowchart LR
    Client["AI Client<br/>(Claude Desktop / Cursor / OpenCode)"] <-->|"MCP JSON-RPC (stdio)"| Server["MCPServer<br/>(src/netops_mcp/server.py)"]

    Server -->|"Load inventory & .env secrets"| Config["Config Loader<br/>(config.py)"]
    Server -->|"Vendor dispatch / --mock"| Drivers["Drivers<br/>(MikroTikDriver / CiscoDriver / MockDriver)"]

    Drivers -->|"Pre-flight validation"| Security["Security Allowlist<br/>(security.py)"]

    Security -->|"HTTPS/HTTP REST API<br/>(GET + diagnostic ping/traceroute)"| MikroTik["MikroTik RouterOS v7<br/>(GNS3 / Lab)"]
    Security -->|"SSH + TextFSM JSON<br/>(show + bounded ping/traceroute)"| Cisco["Cisco IOS<br/>(GNS3 / Lab)"]
```

<div dir="rtl">

---

## مدل امنیتی دو لایه

برای حذف کامل ریسک تغییر ناخواسته کانفیگ توسط مدل هوش مصنوعی، امنیت پروژه در **دو لایه مستقل** پیاده‌سازی شده است:

### لایه اول — کنترل دسترسی سمت تجهیز (RBAC روی روتر)
- **میکروتیک RouterOS v7:** استفاده از یک گروه کاربری اختصاصی و غیرتغییردهنده (`policy=read,test,rest-api`) بدون مجوزهای `write`، `policy` یا `reboot`؛ به این ترتیب کاربر فقط امکان خواندن وضعیت و اجرای تست‌های شبکه (`test`) را دارد و خود روتر هرگونه تغییر کانفیگ را رد می‌کند.
- **سیسکو IOS:** اتصال با یک کاربر محدود فقط-خواندنی (یا Parser View محدود به دستورات `show`، `ping` و `traceroute`).

### لایه دوم — لیست سفید سخت‌گیرانه در کد (Application Allowlist)
- **اعتبارسنجی درخواست‌های میکروتیک (`validate_mikrotik_request`):**
  - فقط endpointهای مجاز `GET` (مثل `/rest/interface`، `/rest/ip/route`، `/rest/ip/arp`، `/rest/log`، `/rest/system/resource`) و دو endpoint تشخیصی محدودشده `POST` (`/rest/ping` و `/rest/tool/traceroute`) مجاز هستند.
  - متدهای `PUT`، `PATCH`، `DELETE`، مسیرهای تغییردهنده (`/rest/system/reboot`، `/rest/interface/set`، `/rest/ip/route/add`)، تلاش‌های Path Traversal (`..`، `%2e`) و درخواست‌های `POST` غیرمجاز **پیش از ارسال هرگونه درخواست HTTP** با خطای `SecurityViolationError` مسدود می‌شوند.
- **اعتبارسنجی دستورات سیسکو (`validate_cisco_command`):**
  - فقط دستورات `show <subcommand>` (با فیلترهای خواندنی امن مثل `include`، `exclude`، `begin`، `section`، `count`) و `ping` / `traceroute` غیرتعاملی با پارامترهای محدودشده مجاز هستند.
  - دستوراتی مثل `configure terminal`، `conf t`، `write`، `erase`، `reload`، `delete`، `copy`، `shutdown`، `no ...`، کاراکترهای تزریق دستور (`;`، `&`، `>`، `<`، `\n`)، ریدایرکت‌ها (`| redirect`، `| tee`) و مسیرهای فایل‌سیستم (`flash:`، `tftp:`) مسدود می‌شوند.
- **متادیتای MCP و جداسازی رمزها:**
  - تمامی ابزارهای MCP با `ToolAnnotations(read_only_hint=True, destructive_hint=False)` ثبت شده‌اند.
  - فایل `inventory.yaml` فقط نام متغیرهای محیطی را نگه می‌دارد؛ رمزهای واقعی در `.env` (ایگنورشده در `.gitignore`) نگهداری و با `SecretStr` در Pydantic خوانده می‌شوند.

---

## ابزارهای اکسپوزشده در MCP

| ابزار (Tool) | کاربرد |
| :--- | :--- |
| `list_devices` | نمایش لیست تجهیزات تعریف‌شده در `inventory.yaml` (بدون افشای رمز عبور) |
| `get_interfaces` | دریافت وضعیت عملیاتی اینترفیس‌ها، لینک/پروتکل، MTU، MAC و شمارنده‌های ترافیک |
| `get_routing_table` | دریافت جدول مسیریابی فعال (Static، Connected و روت‌های داینامیک مثل OSPF/BGP) |
| `get_arp_table` | دریافت جدول ARP برای عیب‌یابی لایه ۲ و بررسی نگاشت IP به MAC |
| `get_logs` | دریافت آخرین لاگ‌های سیستم (`1` تا `500` خط، پیش‌فرض `50`) |
| `run_ping` | اجرای Ping غیرتعاملی و محدودشده (`count` بین `1` تا `20`، با پشتیبانی اختیاری `source` و `vrf`) |
| `run_traceroute` | اجرای Traceroute محدودشده (`max_hops` بین `1` تا `64`، با پشتیبانی اختیاری `source` و `vrf`) |

---

## راهنمای شروع سریع (Quick Start)

### ۱. کلون کردن مخزن و نصب با `uv`

</div>

```bash
git clone https://github.com/<your-username>/netops-mcp-agent.git
cd netops-mcp-agent
uv sync --python 3.12
```

<div dir="rtl">

### ۲. اجرای فوری با حالت `--mock` (بدون نیاز به روتر یا GNS3)

اگر می‌خواهید سرور را سریع تست یا دمو کنید و در حال حاضر به روترهای GNS3 دسترسی ندارید، می‌توانید سرور را با فلگ `--mock` روی تجهیزات شبیه‌سازی‌شده MikroTik و Cisco اجرا کنید (تمامی اعتبارسنجی‌های امنیتی در این حالت هم فعال هستند):

</div>

```bash
uv run netops-mcp --mock
```

<div dir="rtl">

### ۳. تنظیم برای لابراتوار واقعی (GNS3 / روترهای واقعی)

فایل‌های نمونه را کپی کرده و IP مدیریت و اطلاعات ورود روترهای خود را وارد کنید:

</div>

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

<div dir="rtl">

#### آماده‌سازی روترها در GNS3
- **میکروتیک CHR (RouterOS v7 به بالا):**

</div>

```rsc
/ip service enable www-ssl
# یا برای تست HTTP در لابراتوار (مطابق protocol: http در inventory.yaml):
/ip service enable www
# ساخت گروه فقط-خواندنی + تست (گروه read به تنهایی مجوز test برای ping/traceroute ندارد):
/user group add name=netops-ro policy=read,test,rest-api
/user add name=netops_ro password=STRONG_PASSWORD group=netops-ro
```

<div dir="rtl">

- **سیسکو IOS / IOSv:**
  - فعال‌سازی SSH v2 (`ip ssh version 2` و `transport input ssh` روی `line vty 0 4`).
  - ایجاد یک کاربر محدود فقط-خواندنی (`username netops_ro privilege 1 secret ...` یا Parser View).

---

## اتصال به کلاینت‌های هوش مصنوعی

> در نمونه‌های زیر به‌جای `/path/to/netops-mcp-agent` مسیر پوشه کلون‌شده خود را قرار دهید (در ویندوز مثلاً `C:\\path\\to\\netops-mcp-agent`). برای اجرای دمو بدون روتر، کافیست `"--mock"` را به انتهای آرایه `"args"` اضافه کنید.

### Claude Desktop (`claude_desktop_config.json`)

- **ویندوز:** `%APPDATA%\Claude\claude_desktop_config.json`
- **مک:** `~/Library/Application Support/Claude/claude_desktop_config.json`

</div>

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

<div dir="rtl">

### Cursor (`.cursor/mcp.json`)

</div>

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

<div dir="rtl">

### OpenCode (`opencode.json`)

فایل [opencode.example.json](opencode.example.json) را به `opencode.json` (ایگنورشده در `.gitignore`) کپی کنید و نام مدل/پروایدر دلخواه خود را تنظیم نمایید:

</div>

```powershell
Copy-Item opencode.example.json opencode.json
```

<div dir="rtl">

---

## نمونه سناریوی عیب‌یابی

پس از اتصال (روی لابراتوار GNS3 یا در حالت `--mock`)، می‌توانید یکی از اینترفیس‌ها یا روت‌ها را عمداً تغییر دهید و از دستیار بپرسید:

> *«چرا VLAN 20 به `8.8.8.8` دسترسی ندارد؟ تجهیزات `mikrotik-core` و `cisco-edge` را بررسی کن و علت را گزارش بده.»*

دستیار به‌صورت خودکار ابزارهای `list_devices`، `get_interfaces`، `get_routing_table`، `get_arp_table`، `get_logs` و `run_ping` / `run_traceroute` را صدا می‌زند و ریشه مشکل (مثلاً خاموش بودن اینترفیس یا نبود روت) را بدون هیچ‌گونه تغییر در تنظیمات روتر پیدا می‌کند.

---

## اجرای تست‌ها

تست‌های واحد با `pytest`، `respx` (شبیه‌سازی HTTP برای REST API میکروتیک) و `unittest.mock` (شبیه‌سازی Netmiko SSH):

</div>

```bash
uv run pytest -v
```

<div dir="rtl">

---

## ساختار پروژه

</div>

```text
netops-mcp-agent/
├── src/
│   └── netops_mcp/
│       ├── __init__.py
│       ├── config.py          # لودر تنظیمات YAML و رمزهای .env با Pydantic
│       ├── security.py        # لایه اعتبارسنجی و لیست سفید دستورات Read-Only
│       ├── server.py          # سرور MCPServer (stdio)، ابزارها و حالت --mock
│       └── drivers/
│           ├── __init__.py    # اکسپورت درایورها و Factory
│           ├── base.py        # کلاس پایه انتزاعی BaseDriver و خطاهای استاندارد
│           ├── mikrotik.py    # درایور Async برای REST API میکروتیک RouterOS v7
│           ├── cisco.py       # درایور SSH سیسکو IOS با Netmiko و TextFSM
│           └── mock.py        # درایور شبیه‌سازی‌شده برای حالت --mock
├── tests/
│   ├── test_security.py       # تست‌های امنیتی و بارگذاری تنظیمات
│   ├── test_drivers.py        # تست‌های شبیه‌سازی‌شده درایورهای میکروتیک و سیسکو
│   └── test_server.py         # تست‌های ثبت ابزارها، مدیریت خطا و --mock
├── inventory.example.yaml
├── opencode.example.json
├── .env.example
├── pyproject.toml
├── README.md
└── README.fa.md
```
