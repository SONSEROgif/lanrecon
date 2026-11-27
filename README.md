# lanrecon — LAN / Wi-Fi pentest toolkit

> **Только для авторизованных целей.** Все команды — для своей сети и своих
> устройств. Scope-gate и audit-log встроены. Не используй на чужих сетях.

## Архитектура

| Слой | Язык | Файлы |
|---|---|---|
| Скан / обнаружение / ARP | **Rust** | `rust/netscan.rs` → `rust/netscan` |
| Ядро оркестратора | **Rust** + Python-эталон | `rust/core/` (`lanrecon-core`), `orchestrator.py` |
| Воркеры сервисов | Python | `service_actions.py` |
| Движок | Python | `lanrecon.py` |
| Дашборд / визуализация | Python/Tk | `lanrecon_dashboard.py` |
| Контракт | Python | `contract.py` |
| Отчёт / CVE | Python | `report.py`, `enrich.py` |
| Wi-Fi | Python | `wifi.py` |
| MITM/DNS | Python + bettercap | `mitm.py` |
| Scope / БД / цепочки | Python | `scope.py`, `findings_db.py`, `chain.py` |
| Упаковка | Python/bash | `lanrecon`, `lanrecon-dashboard`, `config.py`, `elevate.py` |

## Быстрый старт

```bash
cd ~/Documents/deepseek-harness/default-workspace

# 1) цель и свои устройства
cp scope.json scope.json.bak 2>/dev/null || true   # при желании
cp my_objects.example.json my_objects.json          # подписи своих устройств
cp wifi_scope.example.json wifi_scope.json          # BSSID своей точки

# 2) конфиг
./lanrecon config

# 3) проверка scope
./lanrecon scope --check 192.168.31.1
./lanrecon scope --check 8.8.8.8        # должно быть отказано

# 4) скан (root запросится автоматически)
./lanrecon scan --iface wlan1 --cidr 192.168.31.0/24 \
    --scanner netscan --sniff --web --debug

# 5) оркестратор по результатам
./lanrecon orch --from-results recon_XXX/results.json --plan
./lanrecon orch --from-results recon_XXX/results.json --dry-run

# 6) отчёт + CVE
./lanrecon report --results recon_XXX/results.json --out report
./lanrecon enrich --results recon_XXX/results.json --out enriched.json

# 7) GUI
./lanrecon dashboard        # или ./lanrecon-dashboard
```

## Root

- `scan`, `wifi`, `mitm`, `dashboard` **автоматически перезапускаются через
  `sudo -E`**, если запущены не от root (`elevate.py`). Пароль sudo
  запрашивается в терминале.
- Отключить авто-эскалацию: `./lanrecon --no-root scan ...`.
- Для `report`, `enrich`, `config`, `scope` root не нужен.

## Команды

| Команда | Назначение |
|---|---|
| `scan` | discovery/scan/sniff/mitm/report (движок) |
| `report` | отчёт Markdown + HTML |
| `enrich` | CVE через searchsploit |
| `wifi` | scan / wps / capture / 22000 / hashcat / monitor |
| `orch` | оркестратор: scope, БД, цепочки, CVE |
| `pipeline` | простой план |
| `scope` | scope-gate + audit-log |
| `deps` | проверка/установка тулзов |
| `config` | конфиг |
| `dashboard` | GUI |
| `mitm` | bettercap ARP/DNS (scope-gated) |
| `svc` | действия web/smb/ssh/ldap/rdp/snmp/tls |

## План тестирования на реальной сети

1. **Scope**: `./lanrecon scope --check 192.168.31.1` (allow),
   `./lanrecon scope --check 8.8.8.8` (deny), смотри `audit.log`.
2. **Discovery**: `./lanrecon scan --iface wlan1 --cidr 192.168.31.0/24 --scanner netscan`.
3. **Scan**: добавь `--sniff --web --debug`; результаты в `recon_<ts>/`.
4. **Инвентарь**: открой дашборд, загрузи `results.json`, наведи на узлы.
5. **Авто-команды**: выбери узел → «Авто» → выполни web/smb/ldap/rdp/tls.
6. **Оркестратор**: `./lanrecon orch --from-results … --chain web,nuclei --db findings.db`.
7. **История**: второй прогон → `db diff: +0/+0` (или новые устройства).
8. **Отчёт**: `./lanrecon report --results … --out report` → `report.md/html`.
9. **CVE**: `./lanrecon enrich --results …` → `report.md` с severity.
10. **Wi-Fi** (опционально): `wifi_scope.json` → `wifi --monitor` → `wifi --pipeline --mask-digits 8` → `wifi --stop-monitor`.
11. **MITM** (опционально): `./lanrecon mitm --arp … --dry-run`, затем короткий запуск.

## Тесты

```bash
python3 -m pytest -q tests/      # Python: 24+ тестов
cd rust/core && cargo test       # Rust: таймауты/ok/fail
python3 parity.py                # Python ↔ Rust паритет
```

## Заметки

- `netscan` — нативный Rust-сканер (пул воркеров); `scanner.py` выбирает его
  автоматически, иначе Python-фолбэк `netscan.py`.
- `hcxdumptool`/`airmon-ng` требуют monitor mode; `wifi --monitor` включает,
  `wifi --stop-monitor` возвращает карту в managed-режим.
- bettercap-сессии ограничены `timeout <N>`; MITM разрешён только для целей
  из `scope.json`.
- Карта: кнопка «Загрузить GeoJSON» принимает Natural Earth/OSM-экспорт.

## Современный GUI (CustomTkinter)

- `lanrecon_ctk.py` — округлые виджеты, тёмная тема, терминал-консоль.
- Установка библиотеки (один раз):
  ```bash
  python3 -m pip install --target vendor customtkinter
  ```
- Запуск: `./lanrecon dashboard` или `./lanrecon-dashboard`.
  Если `vendor/customtkinter` нет — откроется старый `lanrecon_dashboard.py`.
- Внутри: терминал (история ↑/↓, алиасы, Tab), выдвижной drawer,
  вкладки «События»/«Логи», плавающее окно логов справа, Ctrl+K.

## Reverse engineering (static)

```bash
python3 reveng.py --check
python3 reveng.py --file ./sample.bin --mode all
# или
./lanrecon reveng --file ./sample.bin --mode all
```

Только статика: `file`, `sha256sum`, `strings`, `readelf`, `objdump`,
`binwalk`, `exiftool`. Образец **не запускается**. Для интерактивного
анализа доступны `r2`, Ghidra (`analyzeHeadless`), `gdb` — следующий шаг.

### r2 / Ghidra (static, authorized samples)

```bash
python3 reveng.py --file ./sample --mode r2        # r2: iI, afl, pdf @ main
python3 reveng.py --file ./sample --mode ghidra    # headless decompile
python3 reveng.py --file ./sample --mode deep      # статика + r2
```

Ghidra-скрипт: `scripts/Decompile.java`. Требуется доступный на запись
`/var/tmp` (на Kali есть); в ограниченных контейнерах Ghidra может падать
на инициализации кэша — это среда, не код.

В CTk-дашборде: **перетащи файл в drop-зону** — запустится `deep`
(статика + r2); кнопки `r2` и `Ghidra` — в drawer.

## Web-арсенал, OSINT, планировщик

```bash
./lanrecon webatk --check
./lanrecon webatk fuzz --url http://lab.local --wordlist /usr/share/wordlists/dirb/common.txt   # dry-run
./lanrecon webatk nuclei --targets http://lab.local --severity high,critical --run
./lanrecon webatk recon --domain example.ru --sources subfinder,amass --run
./lanrecon webatk iocs --pcap sniff.pcap
./lanrecon webatk hashwatch --potfile ~/.hashcat/hashcat.potfile
./lanrecon scheduler --add "30 3 * * *" --profile Normal
./lanrecon scheduler --run-due
```

В GUI: кнопка **Web** на рейке (фаззинг/nuclei/recon/IOC/responder/
hashcat-монитор/план + валидация находок). В отчёте — статусы
confirmed/potential, шаги воспроизведения и MITRE ATT&CK.

Уведомления: в `lanrecon.conf.json` — `telegram_token`, `telegram_chat`,
`webhook_url`.

## Установка (после клонирования)

```bash
cp lanrecon.conf.example.json lanrecon.conf.json
cp scope.example.json scope.json
cp wifi_scope.example.json wifi_scope.json
python3 -m pip install --target vendor customtkinter tkinterdnd2
```

## Установка

```bash
./install.sh --with-ghidra   # тулзы + vendor + Rust + конфиги (Kali)
./install.sh --dry-run       # посмотреть, что будет сделано
```

Подробности и ручная установка для не-Kali: [INSTALL.md](INSTALL.md).
Проверка: `python3 deps.py --list` и `python3 -m pytest -q tests/`.
