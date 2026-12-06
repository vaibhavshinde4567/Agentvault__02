"""AgentVault FastAPI Configuration & Security Settings."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache


class Settings:
    def __init__(self) -> None:
        self.app_name: str = "AgentVault Runtime Security Gateway"
        self.database_url: str = os.getenv(
            "AGENTVAULT_DATABASE_URL",
            "postgresql+psycopg://postgres:postgres@localhost:5432/agentvault",
        )
        self.jwt_secret: str = os.getenv("AGENTVAULT_JWT_SECRET") or secrets.token_hex(32)
        self.jwt_issuer: str = "agentvault"
        self.jwt_audience: str = "agentvault-gateway"
        self.max_delegation_depth: int = int(os.getenv("AGENTVAULT_MAX_DELEGATION_DEPTH", "3"))
        self.olostep_api_key: str = os.getenv("OLOSTEP_API_KEY", "")
        self.gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
