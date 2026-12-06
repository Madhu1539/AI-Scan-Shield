"""Daily retention cleanup script removing expired scan rows (§11, CQ-07)."""

import asyncio
import sys
from pathlib import Path

backend_root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(backend_root))

from app.db.session import get_engine, get_session_factory  # noqa: E402
from app.services.scan_store import cleanup_expired_scans  # noqa: E402


async def main() -> None:
    factory = get_session_factory()
    async with factory() as db:
        removed = await cleanup_expired_scans(db)
        print(f"Retention cleanup removed {removed} expired scan(s).")
    await get_engine().dispose()


if __name__ == "__main__":
    asyncio.run(main())
