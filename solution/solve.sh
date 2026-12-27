#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/patch_files/risk_engine"
ws=/app/workspace
db="${RISK_DB_PATH:-/app/data/risk_engine_fix.db}"
while (($#)); do
  case "$1" in
    --workspace) ws="$2";;
    --db) db="$2";;
    *) exit 2;;
  esac
  shift 2
done
py="${PYTHON_BIN:-python3}"
mkdir -p "$ws"
stage=$(mktemp -d "$ws/.install.XXXXXXXX")
target="$ws/risk_engine"
cleanup() {
  local rc=$?
  if ((rc)) && [[ -d "$stage/previous" ]]; then
    if [[ -e "$target" ]]; then mv "$target" "$stage/rejected"; fi
    mv "$stage/previous" "$target"
  fi
  rm -rf -- "$stage"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
cp -R "$src" "$stage/risk_engine"
"$py" -I -B -c 'import sys; sys.path.insert(0,sys.argv[1]); from risk_engine.app.main import app; from risk_engine import recovery,verification' "$stage"
if [[ -e "$target" ]]; then mv "$target" "$stage/previous"; fi
mv "$stage/risk_engine" "$target"
"$py" -I -B -c 'import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); runpy.run_module("risk_engine.recovery",run_name="__main__")' \
  "$ws" --db "$db" --stage all --batch-size 200
