import threading
import time

import httpx
from fastapi import APIRouter, HTTPException, Query, status

from app.config import get_settings

router = APIRouter(prefix="/api/rates", tags=["rates"])

_lock = threading.Lock()
_cache: dict[str, tuple[float, dict]] = {}


@router.get("")
def get_rates(base: str = Query(default="EUR", pattern=r"^[A-Z]{3}$")) -> dict:
    """Exchange rates from a public API: legitimate outbound (world) traffic."""
    settings = get_settings()
    now = time.monotonic()

    with _lock:
        cached = _cache.get(base)
        if cached and now - cached[0] < settings.rates_cache_seconds:
            return cached[1]

    try:
        response = httpx.get(settings.rates_api_url, params={"base": base}, timeout=5)
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError):
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "rates provider unavailable"
        ) from None

    with _lock:
        _cache[base] = (now, data)
    return data
