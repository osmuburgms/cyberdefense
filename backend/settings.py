import os
from pathlib import Path

from dotenv import load_dotenv


BACKEND_DIR = Path(__file__).resolve().parent
load_dotenv(BACKEND_DIR / ".env")


def env_or_file(name: str) -> str:
    """Lee un ajuste del entorno o de un archivo de secretos."""
    value = os.environ.get(name, "").strip()
    path = os.environ.get(f"{name}_FILE", "").strip()
    if value or not path:
        return value
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError as error:
        raise RuntimeError(f"No se pudo leer {name}_FILE") from error


MONGO_URL = env_or_file("MONGO_URL") or "mongodb://127.0.0.1:27017/?directConnection=true"
