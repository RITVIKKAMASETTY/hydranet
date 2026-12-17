import logging

from fastapi import FastAPI

from app.routers import auth, health, orders, products, rates, uploads

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

app = FastAPI(title="HydraNet lab shop", version="1.0.0")

for router in (health.router, auth.router, products.router, orders.router, uploads.router, rates.router):
    app.include_router(router)
