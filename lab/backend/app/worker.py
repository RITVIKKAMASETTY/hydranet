"""Background worker: processes pending orders and cleans old uploads.

Runs as its own Deployment with `python -m app.worker`.
"""

import logging
import signal
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import delete, select, update

from app.config import get_settings
from app.db import SessionLocal
from app.models import Order, Upload

log = logging.getLogger("worker")
_stop = threading.Event()


def process_orders() -> int:
    with SessionLocal() as session:
        result = session.execute(
            update(Order)
            .where(Order.status == "pending")
            .where(Order.created_at < datetime.now(timezone.utc) - timedelta(seconds=5))
            .values(status="fulfilled")
        )
        session.commit()
        return result.rowcount


def clean_uploads() -> int:
    settings = get_settings()
    cutoff = datetime.now(timezone.utc) - timedelta(hours=settings.upload_retention_hours)

    with SessionLocal() as session:
        expired = list(session.scalars(select(Upload.id).where(Upload.created_at < cutoff)))
        for upload_id in expired:
            (Path(settings.upload_dir) / upload_id).unlink(missing_ok=True)
        if expired:
            session.execute(delete(Upload).where(Upload.id.in_(expired)))
            session.commit()
        return len(expired)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, lambda *_: _stop.set())
    signal.signal(signal.SIGINT, lambda *_: _stop.set())

    interval = get_settings().worker_interval_seconds
    log.info("worker started, interval=%ss", interval)

    while not _stop.is_set():
        try:
            fulfilled = process_orders()
            removed = clean_uploads()
            if fulfilled or removed:
                log.info("fulfilled=%d removed_uploads=%d", fulfilled, removed)
            Path("/tmp/worker-heartbeat").touch()
        except Exception:
            log.exception("worker iteration failed")
        _stop.wait(interval)

    log.info("worker stopped")


if __name__ == "__main__":
    main()
