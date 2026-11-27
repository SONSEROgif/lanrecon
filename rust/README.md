# Rust-часть: сборка и контракт

Внимание: Rust в текущем окружении **не установлен**, исходники не компилировались.
Установка и сборка на твоей машине:

```bash
# установить Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

# 1) нативные хот-пути (std-only, без зависимостей)
cd rust
rustc -O netscan.rs -o netscan
./netscan --mode arp
./netscan --mode discover --cidr 192.168.31.0/24

# 2) ядро-оркестратор
cd core
cargo build --release
./target/release/lanrecon-core \
    --from-results ../../recon_xxx/results.json --plan
./target/release/lanrecon-core \
    --from-results ../../recon_xxx/results.json --dry-run
```

## JSON-контракт (must match `contract.py`)

Запрос оркестратор -> действие:

```json
{
  "contract": "lanrecon.action/v1",
  "id": "<uuid>",
  "target": {"ip": "192.168.31.1", "port": 80, "scheme": "http"},
  "action": "web",
  "params": {"timeout": 60, "retries": 1},
  "meta": {"phase": "web"}
}
```

Ответ действие -> оркестратор:

```json
{
  "contract": "lanrecon.result/v1",
  "id": "<same id>",
  "action": "web",
  "status": "ok",
  "duration_ms": 120,
  "findings": {"live": true, "title": "..."},
  "error": null
}
```

`status` ∈ `ok | fail | skip | timeout`.

## Почему поэтапно

1. Python `orchestrator.py` — исполняемый эталон (фазы, гейты, состояние,
   таймауты, ретраи, JSONL-логи, отчёт).
2. Rust `lanrecon-core` повторяет ту же логику и контракт.
3. Python остаётся только тонким воркером (`service_actions.py`), который
   Rust вызывает и парсит.

Хот-пути (`netscan.rs`): discovery, TCP-скан, чтение ARP-таблицы — без Python.
