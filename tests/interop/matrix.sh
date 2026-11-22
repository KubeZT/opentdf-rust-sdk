#!/bin/sh
set -eu

rust_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
python_root=${1:-"$rust_root/../opentdf-python-sdk"}
python=${PYTHON:-python3}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

"$python" - "$work/input.bin" <<'PY'
import sys
from pathlib import Path

Path(sys.argv[1]).write_bytes(bytes(range(256)) * 8193)
PY

run() {
    sdk=$1
    shift
    case "$sdk" in
        rust) cargo run --quiet --locked --manifest-path "$rust_root/Cargo.toml" --example tdf_driver -- "$@" ;;
        python) "$python" "$python_root/tests/interop/tdf_driver.py" "$@" ;;
        java) mvn -q -f "$rust_root/tests/interop/java/pom.xml" compile exec:java "-Dexec.args=$1 '$2' '$3'" ;;
    esac
}

for writer in rust python java; do
    run "$writer" create "$work/input.bin" "$work/$writer.tdf"
done

for writer in rust python java; do
    for reader in rust python java; do
        output="$work/$writer-to-$reader.bin"
        run "$reader" open "$work/$writer.tdf" "$output"
        cmp "$work/input.bin" "$output"
        printf '%s → %s passed\n' "$writer" "$reader"
    done
done
