# پروژه ۰۱: دستیار هوشمند عیب‌یابی شبکه فقط-خواندنی (Read-Only NetOps MCP Server)

## ۱. پرامپت اصلی برای ایجنت کدنویسی
> **این پرامپت را کپی کرده و در ابتدای کار به ایجنت بدهید:**
>
> «تو یک مهندس ارشد اتوماسیون شبکه (Network Automation) و پایتون هستی. وظیفه تو ساخت یک **سرور MCP (Model Context Protocol) فقط-خواندنی (Read-Only)** با کیفیت پروداکشن به زبان پایتون برای عیب‌یابی تجهیزات شبکه میکروتیک (RouterOS v7 از طریق REST API) و سیسکو (IOS از طریق Netmiko/SSH) است.
>
> **قانون امنیتی حیاتی:** این سرور باید به صورت سخت‌گیرانه فقط دستورات Read-Only را مجاز بداند. هرگونه تلاش برای اجرای دستورات تغییردهنده کانفیگ (مثل `conf t`، `set`، `remove`، `add`، `reboot`) باید در لایه اعتبارسنجی (Validation Layer) قبل از ارسال به دستگاه مسدود شود.
>
> **خروجی‌های مورد انتظار:**
> ۱. یک پروژه تمیز پایتون با استفاده از `uv` یا `poetry` و کتابخانه رسمی `mcp`.
> ۲. درایورهای ماژولار برای تجهیزات (`MikroTikDriver` و `CiscoDriver`) بر پایه یک کلاس انتزاعی مشترک (Abstract Base Class).
> ۳. ابزارهای (Tools) اکسپوز شده در MCP: شامل `get_interfaces`، `get_routing_table`، `get_arp_table`، `get_logs`، `run_ping` و `run_traceroute`.
> ۴. تست‌های واحد (Unit Tests) کامل با خروجی‌های شبیه‌سازی‌شده (Mock) با استفاده از `pytest`.
> ۵. فایل `README.md` شامل دیاگرام معماری (Mermaid)، توضیح مدل امنیتی و راهنمای اتصال به Claude Desktop یا Cursor.
>
> لطفاً بر اساس معماری و پلن گام‌به‌گام زیر پیش برو. هر فاز را جداگانه پیاده‌سازی کن و قبل از رفتن به فاز بعدی از من تأیید بگیر.»

---

## ۲. معماری و ابزارها (Tech Stack)

* **زبان:** Python 3.11+
* **پروتکل:** Model Context Protocol (`mcp` SDK) روی `stdio` (محلی) یا `SSE` (راه‌دور)
* **ارتباط با تجهیزات:** `httpx` (برای REST API میکروتیک) و `netmiko` (برای SSH سیسکو)
* **اعتبارسنجی و تنظیمات:** `pydantic` و `pydantic-settings` (مدیریت فایل `.env`)
* **تست:** `pytest`، `respx` (شبیه‌سازی HTTP) و `unittest.mock`

### ساختار پوشه‌ها
```text
netops-mcp-agent/
├── src/
│   └── netops_mcp/
│       ├── __init__.py
│       ├── server.py          # تعریف سرور MCP و ثبت ابزارها (Tools)
│       ├── config.py          # بارگذاری لیست تجهیزات و رمزها (Pydantic)
│       ├── security.py        # لیست سفید سخت‌گیرانه دستورات Read-Only
│       └── drivers/
│           ├── base.py        # کلاس پایه انتزاعی (Abstract Base Driver)
│           ├── mikrotik.py    # درایور REST API میکروتیک RouterOS v7
│           └── cisco.py       # درایور Netmiko برای سیسکو IOS
├── tests/
│   ├── test_security.py
│   └── test_drivers.py
├── inventory.example.yaml     # نمونه فایل لیست تجهیزات
├── .env.example
├── pyproject.toml
└── README.md
```

---

## ۳. پلن پیاده‌سازی گام‌به‌گام

### فاز ۱: اسکلت پروژه و لایه امنیتی
* [ ] راه‌اندازی پروژه پایتون با فایل `pyproject.toml` (شامل `mcp`، `httpx`، `netmiko`، `pydantic`، `pyyaml`، `pytest`).
* [ ] ساخت `config.py` برای خواندن لیست تجهیزات از `inventory.yaml` و اطلاعات حساس از `.env`.
* [ ] پیاده‌سازی `security.py` با یک Allowlist دقیق برای دستورات مجاز (مثلاً فقط `show *` برای سیسکو و درخواست‌های `GET` یا `POST` امن مثل `/ping` و `/traceroute` برای میکروتیک).
* [ ] نوشتن تست در `tests/test_security.py` برای اثبات اینکه دستورات خطرناک (`configure terminal`، `write erase`، `/system/reboot`) خطای `SecurityViolationError` می‌دهند.

### فاز ۲: پیاده‌سازی درایورهای تجهیزات
* [ ] ساخت `drivers/base.py` با متدهای async شامل: `get_interfaces()`، `get_routes()`، `get_logs(lines=50)`، `ping(target, count=4)`.
* [ ] پیاده‌سازی `drivers/mikrotik.py` با `httpx.AsyncClient` برای ارتباط با REST API نسخه ۷ میکروتیک (`/rest/interface`، `/rest/ip/route`، `/rest/log`).
* [ ] پیاده‌سازی `drivers/cisco.py` با `netmiko` (داخل `asyncio.to_thread`) و استفاده از TextFSM/ntc-templates برای گرفتن خروجی ساختاریافته JSON.
* [ ] نوشتن تست واحد در `tests/test_drivers.py` با خروجی‌های Mock شده.

### فاز ۳: سرور MCP و ثبت ابزارها
* [ ] پیاده‌سازی `server.py` با استفاده از `FastMCP` از پکیج `mcp`.
* [ ] ثبت ابزارها با توضیحات (Docstrings) دقیق تا هوش مصنوعی بداند هر ابزار را چه زمانی و چطور صدا بزند.
* [ ] پیاده‌سازی مدیریت خطا (Error Handling) تا در صورت Timeout یا خطای احراز هویت، به جای کرش کردن سرور، پیام تشخیصی مفید به مدل هوش مصنوعی برگردد.

### فاز ۴: تست در لابراتوار و مستندسازی
* [ ] **[اقدام دستی توسط شما]** یک روتر MikroTik CHR (نسخه ۷ به بالا) یا Cisco IOSv در GNS3/EVE-NG/VirtualBox بالا بیاور. روی میکروتیک سرویس REST API را فعال کن (`/ip service enable www` یا `www-ssl`) و یک کاربر با دسترسی **فقط-خواندنی (read)** بساز.
* [ ] **[اقدام دستی توسط شما]** فایل‌های `inventory.yaml` و `.env` را با IP و مشخصات روتر لابراتوارت پر کن.
* [ ] **[اقدام دستی توسط شما]** سرور MCP را به Claude Desktop یا Cursor وصل کن، عمداً یک روت را خراب یا یک اینترفیس را خاموش کن و از هوش مصنوعی بپرس: *«چرا VLAN 20 به 8.8.8.8 دسترسی ندارد؟»*
* [ ] از روند عیب‌یابی هوش مصنوعی اسکرین‌شات یا GIF بگیر و به `README.md` اضافه کن.
* [ ] فایل `README.md` را با دیاگرام Mermaid تکمیل کن و روی گیتهاب پوش کن.