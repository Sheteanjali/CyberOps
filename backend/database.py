
"""
CyberLab AI - Shared Database Foundation
File: backend/database.py
Version: 2.4.0

Shared SQLAlchemy database foundation.

Supports:
- Centralized database configuration
- SQLAlchemy 2.x
- SQLite WAL
- Connection health checks
- Safe session management
- Model registration
- Schema inspection
- Safe additive SQLite migrations

Existing data is not deleted.
"""

from __future__ import annotations

import importlib
import json
import logging
import os
import threading

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from sqlalchemy import (
    create_engine,
    event,
    inspect,
    text,
)

from sqlalchemy.engine import Engine
from sqlalchemy.engine.url import make_url

from sqlalchemy.orm import (
    DeclarativeBase,
    Session,
    sessionmaker,
)


# ============================================================
# CONFIGURATION
# ============================================================

DATABASE_VERSION = "2.6.0"

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"

DATA_DIR.mkdir(
    parents=True,
    exist_ok=True,
)

DEFAULT_DATABASE_PATH = (
    DATA_DIR / "cyberlab.db"
)

DEFAULT_DATABASE_URL = (
    "sqlite:///"
    + DEFAULT_DATABASE_PATH.as_posix()
)

DATABASE_URL = (
    os.getenv(
        "CYBERLAB_DATABASE_URL",
        DEFAULT_DATABASE_URL,
    ).strip()
    or DEFAULT_DATABASE_URL
)

SQLITE_BUSY_TIMEOUT_MS = 5000

IS_SQLITE = DATABASE_URL.startswith("sqlite")

_INIT_LOCK = threading.RLock()

_INITIALIZED = False


# ============================================================
# DECLARATIVE BASE
# ============================================================

class Base(DeclarativeBase):
    pass


# ============================================================
# ENGINE
# ============================================================

def _engine_options() -> dict[str, Any]:

    options = {
        "pool_pre_ping": True,
        "future": True,
    }

    if IS_SQLITE:

        options["connect_args"] = {
            "check_same_thread": False,
            "timeout": (
                SQLITE_BUSY_TIMEOUT_MS / 1000
            ),
        }

    return options


engine: Engine = create_engine(
    DATABASE_URL,
    **_engine_options(),
)


# ============================================================
# SQLITE CONFIGURATION
# ============================================================

if IS_SQLITE:

    @event.listens_for(engine, "connect")
    def configure_sqlite_connection(
        dbapi_connection,
        connection_record,
    ):

        cursor = dbapi_connection.cursor()

        try:

            cursor.execute(
                "PRAGMA foreign_keys=ON"
            )

            cursor.execute(
                f"PRAGMA busy_timeout="
                f"{SQLITE_BUSY_TIMEOUT_MS}"
            )

            if ":memory:" not in DATABASE_URL:

                try:

                    cursor.execute(
                        "PRAGMA journal_mode=WAL"
                    )

                except Exception:

                    logger.warning(
                        "SQLite WAL could "
                        "not be enabled."
                    )

        finally:
            cursor.close()


# ============================================================
# SESSION FACTORY
# ============================================================

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False,
    future=True,
)


# ============================================================
# FASTAPI SESSION
# ============================================================

def get_db() -> Iterator[Session]:

    db = SessionLocal()

    try:
        yield db

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


# ============================================================
# TRANSACTION CONTEXT
# ============================================================

@contextmanager
def db_session() -> Iterator[Session]:

    db = SessionLocal()

    try:

        yield db

        db.commit()

    except Exception:

        db.rollback()
        raise

    finally:

        db.close()


# ============================================================
# MODEL REGISTRATION
# ============================================================

MODEL_MODULES = (
    "backend.models.event",
    "backend.models.incident",
    "backend.models.advanced",
)


def register_models() -> dict:

    imported = []

    for module_name in MODEL_MODULES:

        try:

            importlib.import_module(
                module_name
            )

            imported.append(
                module_name
            )

        except Exception as exc:

            logger.exception(
                "Model registration failed: %s",
                module_name,
            )

            raise RuntimeError(
                f"Model registration failed: "
                f"{module_name}: {exc}"
            ) from exc

    registered_tables = sorted(
        Base.metadata.tables.keys()
    )

    required_tables = {
        "security_events",
        "security_alerts",
        "investigation_cases",
        "case_evidence",
        "evidence_custody_records",
        "case_timeline_entries",
        "case_response_history",
        "case_reports",
        "evidence_links",
        "twin_sessions",
        "advanced_audit_entries",
        "data_migration_runs",
    }

    missing_tables = (
        required_tables
        - set(registered_tables)
    )

    if missing_tables:

        raise RuntimeError(
            "Required model tables are not "
            "registered: "
            + ", ".join(
                sorted(missing_tables)
            )
        )

    return {
        "registered_modules": imported,
        "registered_tables": registered_tables,
    }


# ============================================================
# SAFE SQLITE MIGRATION
# ============================================================

def migrate_sqlite_schema() -> dict:

    if not IS_SQLITE:

        return {
            "supported": False,
            "message": (
                "Automatic additive migration "
                "is only enabled for SQLite."
            ),
            "migrated_columns": [],
        }

    inspector = inspect(engine)

    existing_tables = set(
        inspector.get_table_names()
    )

    # Explicit migration definitions.
    # Defaults allow existing records
    # to remain valid after column addition.

    timestamp_fallback = "1970-01-01 00:00:00"
    timestamp_definition = (
        "DATETIME NOT NULL "
        f"DEFAULT '{timestamp_fallback}'"
    )

    migration_columns = {

        "investigation_cases": {
            "case_type": "VARCHAR(100)",
            "legacy_source_id": "VARCHAR(200)",
            "evidence":
                "JSON NOT NULL DEFAULT '{}'",
        },

        "evidence_links": {
            "created_at": timestamp_definition,
        },

        "evidence_custody_records": {
            "sequence_number": "INTEGER NOT NULL DEFAULT 1",
        },

        "case_evidence": {
            "source_event_id": (
                "VARCHAR(36) REFERENCES security_events(id)"
            ),
            "source_alert_id": (
                "VARCHAR(36) REFERENCES security_alerts(id)"
            ),
            "integrity_metadata": (
                "JSON NOT NULL DEFAULT '{}'"
            ),
            "custody_count": (
                "INTEGER NOT NULL DEFAULT 0"
            ),
            "custody_head_hash": "VARCHAR(64)",
        },

        "security_alerts": {
            "risk_score":
                "INTEGER NOT NULL DEFAULT 0",

            "updated_at": timestamp_definition,
            "detection_source":
                "VARCHAR(100) NOT NULL DEFAULT 'rule'",
            "assigned_to": "VARCHAR(150)",
            "acknowledged_at": "DATETIME",
            "escalated_at": "DATETIME",
            "resolved_at": "DATETIME",
            "resolution_reason": "TEXT",
            "triage_history":
                "JSON NOT NULL DEFAULT '[]'",
        },

        "security_events": {
            "case_id": (
                "VARCHAR(36) REFERENCES investigation_cases(id)"
            ),
            "source_timestamp": "DATETIME",
            "ingested_at": timestamp_definition,
            "source_metadata":
                "JSON NOT NULL DEFAULT '{}'",
        },

        "twin_sessions": {
            "updated_at": timestamp_definition,

            "version_id":
                "INTEGER NOT NULL DEFAULT 1",
        },
    }

    migrated_columns = []

    with engine.begin() as connection:

        for table_name, columns in (
            migration_columns.items()
        ):

            if table_name not in existing_tables:
                continue

            inspector = inspect(
                connection
            )

            actual_columns = {
                column["name"]
                for column in inspector.get_columns(
                    table_name
                )
            }

            for column_name, definition in (
                columns.items()
            ):

                if column_name in actual_columns:
                    continue

                statement = (
                    f'ALTER TABLE "{table_name}" '
                    f'ADD COLUMN "{column_name}" '
                    f'{definition}'
                )

                logger.warning(
                    "Adding database column: "
                    "%s.%s",
                    table_name,
                    column_name,
                )

                connection.execute(
                    text(statement)
                )

                if column_name in {
                    "created_at",
                    "updated_at",
                }:
                    connection.execute(
                        text(
                            f'UPDATE "{table_name}" '
                            f'SET "{column_name}" = '
                            "CURRENT_TIMESTAMP "
                            f'WHERE "{column_name}" = '
                            ":timestamp_fallback"
                        ),
                        {
                            "timestamp_fallback":
                                timestamp_fallback,
                        },
                    )

                if (
                    table_name == "security_events"
                    and column_name == "ingested_at"
                ):
                    connection.execute(
                        text(
                            'UPDATE "security_events" '
                            'SET "ingested_at" = CURRENT_TIMESTAMP '
                            'WHERE "ingested_at" = '
                            ":timestamp_fallback"
                        ),
                        {
                            "timestamp_fallback":
                                timestamp_fallback,
                        },
                    )

                if (
                    table_name == "security_events"
                    and column_name == "source_timestamp"
                ):
                    connection.execute(
                        text(
                            'UPDATE "security_events" '
                            'SET "source_timestamp" = "timestamp" '
                            'WHERE "source_timestamp" IS NULL'
                        )
                    )

                migrated_columns.append(
                    f"{table_name}.{column_name}"
                )

        if (
            "security_events.source_timestamp" in migrated_columns
            or "security_events.ingested_at" in migrated_columns
        ):
            connection.execute(
                text(
                    'UPDATE "security_events" '
                    'SET "source_metadata" = :migration_metadata '
                    'WHERE "source_metadata" = \'{}\' '
                    'AND "source_timestamp" IS NOT NULL'
                ),
                {
                    "migration_metadata": json.dumps({
                        "timestamp_provenance": {
                            "event_time_source": "legacy timestamp column",
                            "recorded_time_source": (
                                "schema migration time"
                            ),
                            "historical_ingested_at_known": False,
                        }
                    }),
                },
            )

        if "investigation_cases" in existing_tables:
            case_columns = {
                column["name"]
                for column in inspect(connection).get_columns(
                    "investigation_cases"
                )
            }
        else:
            case_columns = set()

        if {
            "id",
            "case_metadata",
            "case_type",
            "legacy_source_id",
        }.issubset(case_columns):
            rows = connection.execute(
                text(
                    'SELECT "id", "case_metadata", "case_type", '
                    '"legacy_source_id" FROM "investigation_cases"'
                )
            ).mappings()

            for row in rows:
                raw_metadata = row["case_metadata"]
                if isinstance(raw_metadata, dict):
                    metadata = raw_metadata
                elif raw_metadata:
                    try:
                        metadata = json.loads(raw_metadata)
                    except (TypeError, ValueError):
                        continue
                else:
                    metadata = {}

                if not isinstance(metadata, dict):
                    continue

                extension = metadata.get("_case_engine")
                fields = (
                    extension.get("fields")
                    if isinstance(extension, dict)
                    else None
                )
                updates = {}
                if (
                    row["case_type"] is None
                    and isinstance(fields, dict)
                    and isinstance(fields.get("case_type"), str)
                    and fields["case_type"].strip()
                ):
                    updates["case_type"] = fields["case_type"][:100]

                if (
                    row["legacy_source_id"] is None
                    and isinstance(metadata.get("legacy_migration"), dict)
                ):
                    updates["legacy_source_id"] = str(row["id"])[:200]

                if updates:
                    assignments = ", ".join(
                        f'"{column}" = :{column}'
                        for column in updates
                    )
                    connection.execute(
                        text(
                            f'UPDATE "investigation_cases" '
                            f'SET {assignments} WHERE "id" = :case_id'
                        ),
                        {**updates, "case_id": row["id"]},
                    )

        if "security_events" in existing_tables:
            if (
                "security_alerts" in existing_tables
                and "investigation_cases" in existing_tables
            ):
                connection.execute(
                    text(
                        'UPDATE "security_events" '
                        'SET "case_id" = ('
                        'SELECT MIN(alert."case_id") '
                        'FROM "security_alerts" AS alert '
                        'WHERE alert."event_id" = "security_events"."id" '
                        'AND alert."case_id" IS NOT NULL'
                        ') '
                        'WHERE "case_id" IS NULL '
                        'AND ('
                        'SELECT COUNT(DISTINCT alert."case_id") '
                        'FROM "security_alerts" AS alert '
                        'WHERE alert."event_id" = "security_events"."id" '
                        'AND alert."case_id" IS NOT NULL'
                        ') = 1'
                        ' AND EXISTS ('
                        'SELECT 1 FROM "investigation_cases" AS case_record '
                        'WHERE case_record."id" = ('
                        'SELECT MIN(alert."case_id") '
                        'FROM "security_alerts" AS alert '
                        'WHERE alert."event_id" = "security_events"."id" '
                        'AND alert."case_id" IS NOT NULL'
                        '))'
                    )
                )
            connection.execute(
                text(
                    'CREATE INDEX IF NOT EXISTS "ix_events_case_id" '
                    'ON "security_events" ("case_id")'
                )
            )

    if "evidence_custody_records" in existing_tables:
        with engine.begin() as connection:
            connection.execute(text(
                'WITH ranked AS ('
                'SELECT "id", '
                'ROW_NUMBER() OVER ('
                'PARTITION BY "evidence_id" '
                'ORDER BY "recorded_at", "id"'
                ') AS sequence_number '
                'FROM "evidence_custody_records"'
                ') '
                'UPDATE "evidence_custody_records" '
                'SET "sequence_number" = ('
                'SELECT ranked.sequence_number '
                'FROM ranked '
                'WHERE ranked.id = "evidence_custody_records"."id"'
                ')'
            ))
            connection.execute(text(
                'UPDATE "case_evidence" '
                'SET "custody_count" = ('
                'SELECT COUNT(*) FROM "evidence_custody_records" '
                'WHERE "evidence_custody_records"."evidence_id" '
                '= "case_evidence"."id"'
                ')'
            ))
            connection.execute(text(
                'UPDATE "case_evidence" '
                'SET "custody_head_hash" = ('
                'SELECT custody."record_hash" '
                'FROM "evidence_custody_records" AS custody '
                'WHERE custody."evidence_id" = "case_evidence"."id" '
                'ORDER BY custody."sequence_number" DESC, '
                'custody."recorded_at" DESC '
                'LIMIT 1'
                ')'
            ))

    return {
        "supported": True,
        "migrated_columns": migrated_columns,
    }


# ============================================================
# SCHEMA INSPECTION
# ============================================================

def inspect_schema() -> dict:

    register_models()

    inspector = inspect(engine)

    existing_tables = set(
        inspector.get_table_names()
    )

    expected_tables = set(
        Base.metadata.tables.keys()
    )

    missing_tables = sorted(
        expected_tables - existing_tables
    )

    extra_tables = sorted(
        existing_tables - expected_tables
    )

    missing_columns = {}

    for table_name in sorted(
        expected_tables & existing_tables
    ):

        actual_columns = {
            column["name"]
            for column in inspector.get_columns(
                table_name
            )
        }

        expected_columns = {
            column.name
            for column in Base.metadata.tables[
                table_name
            ].columns
        }

        differences = sorted(
            expected_columns - actual_columns
        )

        if differences:

            missing_columns[
                table_name
            ] = differences

    return {
        "database_version": DATABASE_VERSION,
        "database_dialect": engine.dialect.name,
        "expected_tables": sorted(
            expected_tables
        ),
        "existing_tables": sorted(
            existing_tables
        ),
        "missing_tables": missing_tables,
        "extra_tables": extra_tables,
        "missing_columns": missing_columns,
        "migration_required": bool(
            missing_tables
            or missing_columns
        ),
        "schema_compatible": not bool(
            missing_tables
            or missing_columns
        ),
    }


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

def init_db() -> None:

    global _INITIALIZED

    if _INITIALIZED:
        return

    with _INIT_LOCK:

        if _INITIALIZED:
            return

        registration = register_models()

        logger.info(
            "Registered tables: %s",
            registration[
                "registered_tables"
            ],
        )

        # Create missing tables.
        Base.metadata.create_all(
            bind=engine
        )

        # Add missing SQLite columns.
        migration_result = (
            migrate_sqlite_schema()
        )

        logger.info(
            "Migration result: %s",
            migration_result,
        )

        # Validate after migration.
        schema = inspect_schema()

        if schema["missing_tables"]:

            raise RuntimeError(
                "Database initialization failed. "
                "Missing tables: "
                + str(
                    schema["missing_tables"]
                )
            )

        if schema["missing_columns"]:

            raise RuntimeError(
                "Database migration incomplete. "
                "Missing columns: "
                + str(
                    schema["missing_columns"]
                )
            )

        if engine.url == make_url(DATABASE_URL):
            from .migrations.legacy_case_import import (
                migrate_case_json_timeline,
                migrate_case_json_evidence,
                migrate_case_relationship_timeline,
                migrate_legacy_event_timestamps,
                migrate_legacy_cases,
            )

            event_timestamp_migration = (
                migrate_legacy_event_timestamps(
                    session_factory=SessionLocal,
                )
            )
            legacy_migration = migrate_legacy_cases(
                session_factory=SessionLocal,
            )
            evidence_migration = migrate_case_json_evidence(
                session_factory=SessionLocal,
            )
            timeline_migration = migrate_case_json_timeline(
                session_factory=SessionLocal,
            )
            relationship_timeline_migration = (
                migrate_case_relationship_timeline(
                    session_factory=SessionLocal,
                )
            )
            logger.info(
                "Case migration results: event_timestamps=%s legacy=%s "
                "evidence=%s timeline=%s relationship_timeline=%s",
                event_timestamp_migration,
                legacy_migration,
                evidence_migration,
                timeline_migration,
                relationship_timeline_migration,
            )

        _INITIALIZED = True

        logger.info(
            "CyberLab database initialized."
        )


# ============================================================
# DATABASE HEALTH
# ============================================================

def database_health() -> dict:

    try:

        with engine.connect() as connection:

            connection.execute(
                text("SELECT 1")
            )

        return {
            "status": "ok",
            "database_connected": True,
            "database_dialect": (
                engine.dialect.name
            ),
            "version": DATABASE_VERSION,
        }

    except Exception:

        logger.exception(
            "Database health check failed."
        )

        return {
            "status": "error",
            "database_connected": False,
            "database_dialect": (
                engine.dialect.name
            ),
            "version": DATABASE_VERSION,
        }


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities() -> dict:

    return {
        "module": (
            "CyberLab Database Foundation"
        ),
        "version": DATABASE_VERSION,
        "database_dialect": (
            engine.dialect.name
        ),
        "sqlite_foreign_keys_enabled": IS_SQLITE,
        "sqlite_wal_configured": IS_SQLITE,
        "transaction_management": True,
        "automatic_rollback": True,
        "model_registration": True,
        "schema_inspection": True,
        "automatic_schema_migration": IS_SQLITE,
        "data_reset_on_initialization": False,
        "registered_model_modules": list(
            MODEL_MODULES
        ),
        "features": [
            "Shared SQLAlchemy Base",
            "Centralized database configuration",
            "FastAPI session dependency",
            "Transactional session management",
            "Connection pool health checks",
            "SQLite foreign-key enforcement",
            "SQLite busy timeout",
            "SQLite WAL configuration",
            "Explicit model registration",
            "Schema inspection",
            "Additive SQLite schema migration",
            "Existing data preservation",
        ],
    }


# ============================================================
# END
# ============================================================
