"""Realistic user traffic for the lab shop.

Configuration comes from the JSON file named by HYDRANET_RUN_CONFIG (written
by run.py). Run standalone for a quick test:

    HYDRANET_RUN_CONFIG=runs/<id>/config.json locust -f locustfile.py --headless \
        --host http://localhost:8080
"""

from __future__ import annotations

import base64
import json
import math
import os
import random
import re
import uuid

import requests
from locust import HttpUser, LoadTestShape, between, events, task

_CONFIG_PATH = os.environ.get("HYDRANET_RUN_CONFIG")
if _CONFIG_PATH:
    with open(_CONFIG_PATH, encoding="utf-8") as handle:
        _RUN = json.load(handle)
else:  # sensible defaults for ad-hoc runs
    _RUN = {
        "seed": 0,
        "duration_seconds": 300,
        "traffic": {
            "peak_users": 10, "min_users": 2, "cycle_seconds": 300,
            "burst_probability": 0.05, "spawn_rate": 2.0,
            "shopper_weight": 6, "catalog_weight": 1, "browser_weight": 4,
            "wait_min": 1.0, "wait_max": 5.0,
        },
    }

TRAFFIC = _RUN["traffic"]
_rng = random.Random(_RUN["seed"])

WORDS = [
    "lamp", "chair", "desk", "mug", "kettle", "shelf", "rug", "clock", "vase",
    "pillow", "mirror", "plant", "frame", "candle", "bowl", "basket", "stool",
]
SEARCHES = WORDS + ["la", "ch", "de", "blue", "oak", ""]

# Small valid sample files for the upload endpoint.
PNG_1PX = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg=="
)
PDF_MIN = (
    b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
    b"2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"
)


def _new_email(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}@lab.test"


@events.test_start.add_listener
def seed_catalog(environment, **_kwargs) -> None:
    """Ensure the shop has products before users arrive."""
    if not environment.host:
        return

    with requests.Session() as session:
        base = environment.host.rstrip("/")
        products = session.get(f"{base}/api/products?limit=100", timeout=10).json()
        if len(products) >= 20:
            return

        response = session.post(
            f"{base}/api/auth/register",
            json={"email": _new_email("seed"), "password": "seed-password-123"},
            timeout=10,
        )
        response.raise_for_status()
        headers = {"Authorization": f"Bearer {response.json()['access_token']}"}

        for _ in range(30 - len(products)):
            name = f"{_rng.choice(['oak', 'blue', 'linen', 'steel', 'clay'])} {_rng.choice(WORDS)}"
            session.post(
                f"{base}/api/products",
                json={
                    "name": name.title(),
                    "description": f"A lovely {name}.",
                    "price": f"{_rng.uniform(4, 250):.2f}",
                    "stock": _rng.randint(20, 500),
                },
                headers=headers,
                timeout=10,
            ).raise_for_status()


class _AuthedUser(HttpUser):
    abstract = True
    wait_time = between(TRAFFIC["wait_min"], TRAFFIC["wait_max"])

    def on_start(self) -> None:
        self.email = _new_email(self.__class__.__name__.lower())
        self.password = "user-password-123"
        response = self.client.post(
            "/api/auth/register",
            json={"email": self.email, "password": self.password},
            name="/api/auth/register",
        )
        self.token = response.json().get("access_token") if response.ok else None

    @property
    def headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def relogin(self) -> None:
        response = self.client.post(
            "/api/auth/login",
            json={"email": self.email, "password": self.password},
            name="/api/auth/login",
        )
        if response.ok:
            self.token = response.json()["access_token"]

    def product_ids(self) -> list[int]:
        response = self.client.get("/api/products?limit=50", name="/api/products")
        return [p["id"] for p in response.json()] if response.ok else []


class Shopper(_AuthedUser):
    """Browses, searches and buys."""

    weight = TRAFFIC["shopper_weight"]

    @task(6)
    def browse(self) -> None:
        offset = random.choice([0, 0, 0, 20, 40])
        self.client.get(f"/api/products?limit=20&offset={offset}", name="/api/products")

    @task(4)
    def search(self) -> None:
        self.client.get(f"/api/products?q={random.choice(SEARCHES)}", name="/api/products?q")

    @task(3)
    def view_product(self) -> None:
        ids = self.product_ids()
        if ids:
            self.client.get(f"/api/products/{random.choice(ids)}", name="/api/products/{id}")

    @task(2)
    def place_order(self) -> None:
        ids = self.product_ids()
        if not ids:
            return
        with self.client.post(
            "/api/orders",
            json={"product_id": random.choice(ids), "quantity": random.randint(1, 3)},
            headers=self.headers,
            name="/api/orders",
            catch_response=True,
        ) as response:
            if response.status_code in (201, 409):  # out of stock is normal
                response.success()

    @task(2)
    def my_orders(self) -> None:
        self.client.get("/api/orders", headers=self.headers, name="/api/orders")

    @task(1)
    def rates(self) -> None:
        with self.client.get("/api/rates", name="/api/rates", catch_response=True) as response:
            if response.status_code == 503:  # upstream API outage is tolerated
                response.success()

    @task(1)
    def session_refresh(self) -> None:
        self.relogin()


class CatalogManager(_AuthedUser):
    """Maintains products and uploads product images and documents."""

    weight = TRAFFIC["catalog_weight"]

    @task(3)
    def create_product(self) -> None:
        name = f"{random.choice(['new', 'classic', 'mini'])} {random.choice(WORDS)}"
        self.client.post(
            "/api/products",
            json={
                "name": name.title(),
                "description": "",
                "price": f"{random.uniform(4, 250):.2f}",
                "stock": random.randint(10, 200),
            },
            headers=self.headers,
            name="/api/products [create]",
        )

    @task(3)
    def restock(self) -> None:
        ids = self.product_ids()
        if not ids:
            return
        product_id = random.choice(ids)
        current = self.client.get(f"/api/products/{product_id}", name="/api/products/{id}")
        if not current.ok:
            return
        body = current.json()
        body["stock"] = body["stock"] + random.randint(10, 100)
        self.client.put(
            f"/api/products/{product_id}",
            json={k: body[k] for k in ("name", "description", "price", "stock", "image_id")},
            headers=self.headers,
            name="/api/products/{id} [update]",
        )

    @task(2)
    def upload(self) -> None:
        name, content, mime = random.choice(
            [
                ("photo.png", PNG_1PX, "image/png"),
                ("spec.pdf", PDF_MIN, "application/pdf"),
                ("notes.txt", b"Restock notes\n" * random.randint(1, 50), "text/plain"),
            ]
        )
        response = self.client.post(
            "/api/uploads",
            files={"file": (name, content, mime)},
            headers=self.headers,
            name="/api/uploads",
        )
        if response.ok:
            self.client.get(
                f"/api/uploads/{response.json()['id']}",
                headers=self.headers,
                name="/api/uploads/{id}",
            )

    @task(1)
    def delete_old_product(self) -> None:
        response = self.client.get("/api/products?q=mini&limit=5", name="/api/products?q")
        if response.ok and response.json():
            with self.client.delete(
                f"/api/products/{response.json()[0]['id']}",
                headers=self.headers,
                name="/api/products/{id} [delete]",
                catch_response=True,
            ) as deleted:
                if deleted.status_code in (204, 404, 409):  # ordered or already gone
                    deleted.success()


class Browser(HttpUser):
    """Anonymous visitor loading the React app and its static assets."""

    weight = TRAFFIC["browser_weight"]
    wait_time = between(TRAFFIC["wait_min"], TRAFFIC["wait_max"] * 2)
    _assets: list[str] = []

    @task(3)
    def load_app(self) -> None:
        response = self.client.get("/", name="/")
        if response.ok and not Browser._assets:
            Browser._assets = re.findall(r'(?:src|href)="(/assets/[^"]+)"', response.text)
        for asset in Browser._assets:
            self.client.get(asset, name="/assets/*")

    @task(2)
    def client_route(self) -> None:
        # SPA routes fall back to index.html via try_files.
        self.client.get(random.choice(["/products", "/orders", "/login"]), name="/[spa route]")

    @task(2)
    def list_products(self) -> None:
        self.client.get("/api/products", name="/api/products")


class CompressedDayShape(LoadTestShape):
    """User count follows a sine "day" with random short bursts."""

    def __init__(self) -> None:
        super().__init__()
        self._rng = random.Random(_RUN["seed"] + 1)
        self._burst_until = -1.0
        self._next_burst_check = 0.0

    def tick(self):
        elapsed = self.get_run_time()
        if elapsed >= _RUN["duration_seconds"]:
            return None

        low, peak = TRAFFIC["min_users"], TRAFFIC["peak_users"]
        phase = (elapsed % TRAFFIC["cycle_seconds"]) / TRAFFIC["cycle_seconds"]
        users = low + (peak - low) * (0.5 - 0.5 * math.cos(2 * math.pi * phase))

        if elapsed >= self._next_burst_check:
            self._next_burst_check = elapsed + 30
            if self._rng.random() < TRAFFIC["burst_probability"]:
                self._burst_until = elapsed + self._rng.uniform(20, 90)
        if elapsed < self._burst_until:
            users *= 1.8

        return max(1, round(users)), TRAFFIC["spawn_rate"]
