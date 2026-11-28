#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
test -f "$repo/target/quarkus-app/quarkus-run.jar"
docker run --rm --network none --cap-drop ALL --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt no-new-privileges \
  --mount "type=bind,src=$repo/target/quarkus-app,dst=/lab/app,readonly" \
  --mount "type=bind,src=$repo/scripts,dst=/lab/scripts,readonly" \
  sha256:3792f1d4b72536f631ce972bd7b7a869eaa7ff924d828fa9b7e710f68f0688e9 \
  python3 -u /lab/scripts/test-standard-leases.py
