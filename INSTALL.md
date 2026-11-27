# Установка lanrecon

## Быстрая установка (Kali)

```bash
cd lanrecon
./install.sh --with-ghidra
```

Скрипт:
1. ставит тулзы через `apt` (nmap, nuclei, gobuster, ffuf, subfinder, amass,
   theHarvester, responder, hashcat, hcxtools, aircrack-ng, radare2, binwalk,
   exiftool, rclone и остальные);
2. кладёт Python-библиотеки в `vendor/` (CustomTkinter, tkinterdnd2,
   scapy, maxminddb);
3. собирает Rust-бинари (`rust/netscan`, `lanrecon-core`) — rustup
   поставится сам (минимальный профиль, без правки `~/.profile`);
4. создаёт конфиги из `*.example.json` (существующие не трогает);
5. выводит `deps.py --list` — видно, чего не хватает.

Флаги:

| Флаг | Что делает |
|---|---|
| `--with-ghidra` | дополнительно ставит Ghidra (тяжёлый, для headless-декомпиляции) |
| `--skip-rust` | не ставить rustup и не собирать Rust-часть |
| `--dry-run` | только показать команды, ничего не выполнять |

## Вручную (не-Kali / Debian)

1. Тулзы из списка `APT_PKGS` в `deps.py` — через apt, GitHub-releases
   или go-install (для nuclei/gobuster/ffuf/subfinder/amass/httpx).
2. Библиотеки:
   ```bash
   python3 -m pip install --target vendor customtkinter tkinterdnd2 scapy maxminddb
   ```
3. Rust (опционально):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path
   export PATH="$HOME/.cargo/bin:$PATH"
   cargo build --release --manifest-path rust/core/Cargo.toml
   rustc -O rust/netscan.rs -o rust/netscan
   ```
4. Конфиги:
   ```bash
   cp lanrecon.conf.example.json lanrecon.conf.json
   cp scope.example.json scope.json
   cp wifi_scope.example.json wifi_scope.json
   cp my_objects.example.json my_objects.json
   ```
5. Проверка:
   ```bash
   python3 deps.py --list
   ```

## Проверка после установки

```bash
./lanrecon --version          # lanrecon 0.1.0
python3 -m pytest -q tests/   # 48+ тестов
./lanrecon-dashboard          # GUI
```

## Обязательно перед сканом

В `scope.json` — только **свои** подсети, в `wifi_scope.json` — только
**свои** BSSID. Все действия фиксируются в `audit.log`.
