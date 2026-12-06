import json
import sys
from pathlib import Path

# Ensure backend root is on sys.path
backend_root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(backend_root))

from app.main import app  # noqa: E402


def export_openapi() -> None:
    contracts_dir = backend_root.parent / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)
    openapi_path = contracts_dir / "openapi.json"
    schema = app.openapi()
    openapi_path.write_text(json.dumps(schema, indent=2), encoding="utf-8")
    print(f"Exported OpenAPI schema to {openapi_path}")


if __name__ == "__main__":
    export_openapi()
