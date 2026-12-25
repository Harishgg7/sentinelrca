"""FastAPI app factory serving both REST API and compiled React dashboard."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from sentinelrca.api.routes import router
from sentinelrca.config import default_project_root


def create_app() -> FastAPI:
    app = FastAPI(
        title="SentinelRCA API",
        version="1.0.0",
        description="Read-only AI Incident Intelligence & Approval Package platform (SHAASTRA 2027).",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        ],
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
    app.include_router(router)

    dist_dir = default_project_root() / "frontend" / "dist"
    if dist_dir.exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str) -> FileResponse:
            target = (dist_dir / full_path).resolve()
            if full_path and target.is_file() and target.is_relative_to(dist_dir.resolve()):
                return FileResponse(str(target))
            return FileResponse(str(dist_dir / "index.html"))

    return app


app = create_app()
