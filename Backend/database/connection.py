import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

# Read the Database URL from Docker, otherwise fallback to SQLite (for local testing)
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./security_logs.db")

# SQLite needs a special argument, Postgres does not
if DATABASE_URL.startswith("sqlite"):
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
else:
    engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()
