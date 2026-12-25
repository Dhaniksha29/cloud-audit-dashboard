"""SQLite engine, sessions, and table creation.

The default file is ./audit.db. Docker Compose overrides this with DATABASE_URL
so the same code writes to the mounted data volume.
"""

import os
from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# Models already register their tables on this Base. Re-export it so callers
# and init_db() share one metadata registry.
from app.models import Base

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./audit.db")

# FastAPI handles requests on more than one thread. SQLite otherwise refuses
# a connection that was opened on a different thread.
_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=_connect_args)
# autoflush stays off so an anomaly check can read older rows before the new sample is written.
SessionLocal = sessionmaker(bind=engine, autoflush=False)


def get_db() -> Iterator[Session]:
    """Yield a request-scoped session and always close it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create any missing tables. Safe to call on every startup."""
    Base.metadata.create_all(bind=engine)
