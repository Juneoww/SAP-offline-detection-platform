#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
BIN=""
for c in ./sap-eval-console-linux-amd64 ./sap-eval-console-linux-arm64 ./dist/sap-eval-console ./sap-eval-console; do
  if [[ -x "$c" ]]; then
    BIN="$c"
    break
  fi
done
if [[ -z "$BIN" ]]; then
  echo "未找到可执行文件，请 chmod +x sap-eval-console-linux-amd64 或 arm64" >&2
  exit 1
fi
exec "$BIN" -config config.json -web web/dist
