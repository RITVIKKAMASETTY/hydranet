"""Exec liveness probe for the worker: fails if the heartbeat is stale.

Kubelet runs this inside the container (`python -m app.healthcheck`), which
produces a short-lived process outside the entrypoint tree: a deliberate
hard negative for the detector.
"""

import sys
import time
from pathlib import Path

MAX_AGE_SECONDS = 60

try:
    age = time.time() - Path("/tmp/worker-heartbeat").stat().st_mtime
except FileNotFoundError:
    sys.exit(1)

sys.exit(0 if age < MAX_AGE_SECONDS else 1)
