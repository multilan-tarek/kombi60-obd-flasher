# Cluster OBD Flasher

PySide6 for macOS and Linux. Requires Python 3.10+ and a BMW K+DCAN cable.
Flashing requires WinKFP/NFS with CrossOver on macOS or Wine on Linux.

## Setup

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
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
