#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cluster_python=${CLUSTER_FLASHER_PYTHON:-"$project_dir/.venv/bin/python"}
if [ ! -x "$cluster_python" ]; then
    printf '%s\n' 'Create the Python environment first; see README.md.' >&2
    exit 1
fi
cd "$project_dir"
exec "$cluster_python" -m src "$@"
