"""Product naming and settings shared by the dashboard and its exports."""

import os

APP_NAME = "OctetVellum"
APP_SLUG = "octetvellum"
METADATA_READER = f"{APP_NAME} metadata reader"


def project_setting(name: str) -> str | None:
    """Prefer the current setting and accept names used by earlier installations."""
    return os.environ.get(f"OCTETVELLUM_{name}") or os.environ.get(f"REVERSAI_{name}")


def display_tools(tools: dict) -> dict:
    return {METADATA_READER if name == "ReversAI metadata reader" else name: value for name, value in tools.items()}
