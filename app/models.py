from sqlalchemy import Column, Integer, String, DateTime, Boolean, create_engine, inspect
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime, timezone
import os

Base = declarative_base()


def utcnow_naive() -> datetime:
    """Naive UTC timestamp — replaces the deprecated datetime.utcnow().

    SQLite stores naive datetimes and unchanged_for is computed as
    (last_checked - changed_at).days, so stored values must stay naive; mixing
    tz-aware values with the existing naive rows would raise on subtraction.
    This returns the same naive-UTC convention without the deprecation warning.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


class DKIMRecord(Base):
    __tablename__ = "dkim_records"
    id = Column(Integer, primary_key=True)
    domain = Column(String, index=True)
    selector = Column(String, index=True)
    txt = Column(String)
    key_length = Column(Integer)
    last_checked = Column(DateTime, default=utcnow_naive)
    changed_at = Column(DateTime)
    unchanged_for = Column(Integer)
    changed = Column(Boolean, default=False)


class DKIMSelector(Base):
    __tablename__ = "dkim_selectors"
    id = Column(Integer, primary_key=True)
    domain = Column(String, index=True)
    selector = Column(String, index=True)
    last_checked = Column(DateTime)


# SQLite in the project root
DB_PATH = "/opt/data/db/dkim.db"
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
engine = create_engine(f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _migrate_add_missing_columns():
    """Additive startup migration for the bind-mounted SQLite volume.

    create_all() only creates MISSING tables; it never ALTERs an existing one,
    so a newly added model column (key_length was added by hand before) would
    make a rebuild die with 'no such column' against a persistent db. This
    compares each model's columns to the live table (PRAGMA table_info) and
    ADDs anything absent. SQLite supports additive ALTER TABLE ADD COLUMN;
    destructive changes are never attempted (those need a manual migration).
    """
    inspector = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if not inspector.has_table(table.name):
                continue  # create_all() already handled brand-new tables
            existing = {row[1] for row in conn.exec_driver_sql(f"PRAGMA table_info({table.name})")}
            for column in table.columns:
                if column.name not in existing:
                    col_type = column.type.compile(engine.dialect)
                    conn.exec_driver_sql(
                        f"ALTER TABLE {table.name} ADD COLUMN {column.name} {col_type}"
                    )
                    print(f"migrate: added {table.name}.{column.name} {col_type}")


def init_db():
    Base.metadata.create_all(bind=engine)
    _migrate_add_missing_columns()