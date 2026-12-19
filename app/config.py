import os


class Settings:
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./release_gate.db")
    api_key: str = os.getenv("API_KEY", "dev-only-change-me")


settings = Settings()
