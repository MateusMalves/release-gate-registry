from fastapi import FastAPI

from app.api import router

app = FastAPI(
    title="Release Gate Registry",
    description=(
        "Build provenance, quality gates and environment promotions "
        "for internal services."
    ),
    version="0.1.0",
)
app.include_router(router)
