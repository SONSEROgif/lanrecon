# LAN Recon

> Локальный red-team фреймворк для собственной сети: сканирование,
> веб-атаки, Wi-Fi, MITM, реверс-инжиниринг и отчёты — Python + Rust,
> современный GUI на CustomTkinter.

![python](https://img.shields.io/badge/python-3.10+-blue)
![tests](https://img.shields.io/badge/tests-52%20passed-green)
![license](https://img.shields.io/badge/license-MIT-lightgrey)
![platform](https://img.shields.io/badge/platform-Kali%20%2F%20Debian-red)

**⚠️ Только для своих систем и сетей, на которые у тебя есть разрешение.**
Все действия проходят через scope-проверку и пишутся в `audit.log`.

---

## Возможности

| Модуль | Что умеет |
|---|---|
| **Движок** (`lanrecon.py` + Rust `netscan`) | discovery, порты/сервисы, vuln-скрипты, sniff (pcap + анализ), web (httpx), nuclei, searchsploit, geo/ASN, `results.json` |
| **Оркестратор** | цепочки задач web→nuclei→smb→ssh→ldap→rdp→snmp→tls с гейтами, scope и retry; SQLite-находки с diff |
| **GUI** (`lanrecon_ctk.py`) | тёмный CustomTkinter: терминал-консоль, рейка слева, графики, интерактивный граф сети, карточки хостов, тосты, DnD, профили скана, ETA |
| **Web-арсенал** (`webatk.py`) | фаззинг (ffuf/gobuster), nuclei-менеджер, пассивный recon (subfinder/amass/dnsenum/theHarvester→httpx), IOC из pcap, responder, hashcat-монитор |
| **Валидация** | confirmed/potential + шаги воспроизведения по каждой находке |
| **Wi-Fi** (`wifi.py`) | iw-скан, WPS (wash), захват (hcxdumptool), конвертация в hc22000, hashcat `-m 22000`, monitor on/off |
| **MITM** (`mitm.py`) | ARP-poison (scapy), bettercap ARP/DNS-команды со scope-проверкой |
| **Реверс** (`reveng.py`) | статика (file/strings/readelf/objdump/binwalk/exiftool) + r2 (`pdf @ main`) + Ghidra headless (декомпиляция) |
| **Отчёты** (`report.py`) | Markdown + HTML: severity, рекомендации, **MITRE ATT&CK**-маппинг, статусы находок |
| **Планировщик** (`scheduler.py`) | cron-задачи, скан + diff + алерты в Telegram/вебхук |
| **Бандлы** | zip: results + логи + отчёты → файл / папку / облако (rclone) |

## Архитектура

```
Python (оркестрация/UI)  ──JSON contract──▶  Rust (горячие пути: скан, ожидание)
lanrecon.py / orchestrator.py                 rust/netscan, rust/core
gui: lanrecon_ctk.py (CustomTkinter)          контракт: lanrecon.action/v1,
                                              lanrecon.result/v1
```

## Быстрый старт

```bash
git clone <твой-репозиторий> && cd lanrecon
./install.sh --with-ghidra        # тулзы + vendor + Rust + конфиги

# отредактируй scope.json — ТОЛЬКО свои подсети
./lanrecon-dashboard              # GUI (запросит sudo)
./lanrecon scan --no-root         # или быстрый скан из терминала
```

## Установка

```bash
./install.sh --with-ghidra   # всё сразу (Kali)
./install.sh --dry-run       # посмотреть команды
./install.sh --skip-rust     # без Rust-части
```

Шаги: apt-тулзы → Python в `vendor/` → сборка Rust → конфиги из
`*.example.json` → `deps.py --list`.
Подробно, включая ручную установку для не-Kali: [INSTALL.md](INSTALL.md).

## GUI

```
┌────┬──────────────────────────────┬─────────────┐
│Скан│  📦 drop-зона (reverse)      │  События    │
│Рез.│  терминал goida@lanrecon:~$  │  Логи       │
│Граф│  (история, алиасы, Tab)      │  [важное]   │
│Логи│                              │             │
│Рев.│  статус: скан 2/5 • ETA 1м   │  📌 📈 Ctrl+K│
│Web │──────────────────────────────┴─────────────┘
│Настр│ профиль: Safe/Normal/Aggressive
└────┴────────────────────────────────────────────
```

- **Ctrl+K** — палитра действий с историей;
- **F5** — перескан, **Ctrl+L** — очистить, **Ctrl+R** — результаты;
- тема/размер окна запоминаются (`ui_state.json`);
- 📌 — прикрепить окно к правому краю (следует за главным окном);
- «Результаты» — фильтр, клик по хосту = карточка, кнопки действий,
  «Сравнить» (diff с прошлым прогоном), «Бандл».

## CLI

```bash
./lanrecon scan --cidr 192.168.1.0/24 --out recon_1
./lanrecon orch  --from-results recon_1/results.json --chain web,nuclei,smb --plan
./lanrecon enrich --results recon_1/results.json
./lanrecon report --results recon_1/results.json --format both
./lanrecon wifi --scan                    # точки доступа
./lanrecon wifi --capture --bssid AA:..   # WPA-захват (свой AP!)
./lanrecon reveng --file ./fw.bin --mode deep
./lanrecon webatk fuzz --url http://lab.local --wordlist dirb/common.txt
./lanrecon scheduler --add "30 3 * * *" --profile Normal
```

## Безопасность и scope

- Разрешения проверяются по `scope.json` (CIDR) и `wifi_scope.json`
  (BSSID); каждое действие — строка в `audit.log`.
- Эксплуатация ручная/пошаговая: автономного «сломать всё» нет.
- Сканы сохраняются локально; в git уходят только `*.example.json`.

## Тесты

```bash
python3 -m pytest -q tests/     # 52 теста: контракты, парсеры,
                                # оркестратор, wifi, elevate, webatk,
                                # scheduler, attack_map, install
```

## Структура

```
lanrecon.py      движок            lanrecon_ctk.py   GUI (CustomTkinter)
orchestrator.py  оркестратор       report.py         отчёты + MITRE
webatk.py        web-арсенал       scheduler.py      плановые сканы
wifi.py / mitm.py / reveng.py      enrich.py         CVE-обогащение
findings_db.py   SQLite + diff     chain.py          шаблоны цепочек
rust/            Rust: netscan, core       tests/     pytest
install.sh / INSTALL.md / GIT.md  vendor/ (после установки)
```

## Как залить на свой GitHub

Пошагово (токен + создание репозитория + push): [GIT.md](GIT.md).

## Лицензия

MIT — см. [LICENSE](LICENSE).
