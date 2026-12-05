#!/usr/bin/env bash
# Apply current configs/settings.json into the AmneziaWG container via mynet-ui (or local python3).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if docker inspect -f '{{.State.Running}}' mynet-ui 2>/dev/null | grep -qi true; then
  docker exec mynet-ui python3 -c '
import sys
from pathlib import Path
from webui.app import AppContext
ctx = AppContext(Path("/opt/mynet"))
res = ctx.engine.apply_all(refresh_zones=False, reason="cli-apply")
if not res.get("ok"):
    print("ERROR:", res.get("error"), file=sys.stderr)
    sys.exit(1)
print(res.get("output", "OK"))
'
else
  MYNET_ROOT="${ROOT_DIR}" python3 -c '
import os, sys
from pathlib import Path
from webui.app import AppContext
ctx = AppContext(Path(os.environ["MYNET_ROOT"]))
res = ctx.engine.apply_all(refresh_zones=False, reason="cli-apply-host")
if not res.get("ok"):
    print("ERROR:", res.get("error"), file=sys.stderr)
    sys.exit(1)
print(res.get("output", "OK"))
'
fi
