from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings
from pydantic import ConfigDict


class Settings(BaseSettings):
    model_config = ConfigDict(env_prefix="TRIAGE_")

    database_url: str = f"sqlite:///{Path(__file__).resolve().parents[2] / 'triage.db'}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
