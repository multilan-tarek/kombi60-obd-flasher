# Cluster OBD Flasher

PySide6 for macOS and Linux. Requires Python 3.10+ and a K+DCAN cable.

## Setup

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
```

Import the level-3 key from SGIDC.AS2 once before flashing:

```sh
.venv/bin/python -m src.catalog --catalog /path/to/SGIDC.AS2 --winkfpt /path/to/winkfpt.exe
```

## Run

```sh
./start.sh
```

## Emulator connection

```sh
./start.sh --host 127.0.0.1 --port 6801
```

The emulator must use the same OBD port.
