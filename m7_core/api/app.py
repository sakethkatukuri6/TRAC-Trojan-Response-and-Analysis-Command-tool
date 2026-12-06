"""FastAPI Application factory for M7 Core API."""
from __future__ import annotations

from contextlib import asynccontextmanager
from fastapi import FastAPI
from m1_ingestion.admission import configure_upload_admission
from m7_core.contract.loader import get_openapi_spec, get_platform_version
from m7_core.database import init_db
from m7_core.api.routers import health, sections, actions, analyses, events, exports, auth_routes
from m7_core.metrics import install_metrics_middleware, metrics_endpoint


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


def create_app() -> FastAPI:
    spec = get_openapi_spec()
    info = spec.get("info", {})
    app = FastAPI(
        title=info.get("title", "Malware Analysis Platform API (M7)"),
        version=get_platform_version(),
        description=info.get("description", "M7 Core API and Orchestration"),
        lifespan=lifespan,
    )
    configure_upload_admission(app)

    # Mount routers
    app.include_router(health.router)
    app.include_router(sections.router)
    app.include_router(actions.router)
    app.include_router(analyses.router)
    app.include_router(events.router)
    app.include_router(exports.router)
    app.include_router(auth_routes.router)

    install_metrics_middleware(app, service="m7-core-api")
    app.add_api_route("/metrics", metrics_endpoint, methods=["GET"], include_in_schema=False)

    return app


app = create_app()
