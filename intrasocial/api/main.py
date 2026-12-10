"""FastAPI application factory for IntraSocial."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from intrasocial.api.routes import router
from intrasocial.database import init_db


def create_app(db_path: str | None = None) -> FastAPI:
    """Create and configure the IntraSocial FastAPI application."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_db(app.state.db_path)
        yield

    app = FastAPI(
        title="IntraSocial REST API",
        description="LAN-based internal social media platform with RBAC, lazy feed streaming, and E2EE messaging.",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.db_path = db_path

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(router)
    return app


app = create_app()
