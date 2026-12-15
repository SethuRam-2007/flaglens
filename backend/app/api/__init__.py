"""FastAPI application exposing the FlagLens analysis, verification, and explainability pipeline."""

from app.api.main import app, create_app

__all__ = ["app", "create_app"]
