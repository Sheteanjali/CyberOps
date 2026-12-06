
"""
CyberLab AI - Advanced Database Models
File: backend/models/advanced.py
"""

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)

from sqlalchemy.ext.mutable import MutableDict

from sqlalchemy.orm import (
    Mapped,
    mapped_column,
)

from ..database import Base


MODEL_VERSION = "2.3.0"

DEFAULT_ACTOR = "training_user"
DEFAULT_ORGANIZATION = "Training Organization"

EVIDENCE_CONFIDENCE_LEVELS = (
    "low",
    "medium",
    "high",
)

MAX_ORGANIZATION_NAME_LENGTH = 150


def now() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid4())


def default_json_object() -> dict:
    return {}


class EvidenceLink(Base):
    __tablename__ = "evidence_links"

    __table_args__ = (
        CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name="ck_evidence_links_confidence",
        ),
        CheckConstraint(
            "source_event_id <> target_event_id",
            name="ck_evidence_links_distinct_events",
        ),
        Index(
            "ix_evidence_links_case_source",
            "case_id",
            "source_event_id",
        ),
        Index(
            "ix_evidence_links_case_target",
            "case_id",
            "target_event_id",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=new_uuid,
    )

    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id"),
        nullable=False,
        index=True,
    )

    source_event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_events.id"),
        nullable=False,
    )

    target_event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_events.id"),
        nullable=False,
    )

    reason: Mapped[str] = mapped_column(
        String(300),
        nullable=False,
    )

    confidence: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="medium",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=now,
    )

    def __repr__(self):
        return (
            f"EvidenceLink("
            f"id={self.id!r}, "
            f"case_id={self.case_id!r}, "
            f"confidence={self.confidence!r})"
        )


class TwinSession(Base):
    __tablename__ = "twin_sessions"

    __table_args__ = (
        CheckConstraint(
            "length(name) BETWEEN 2 AND 150",
            name="ck_twin_sessions_name_length",
        ),
        CheckConstraint(
            "version_id >= 1",
            name="ck_twin_sessions_version_positive",
        ),
        Index(
            "ix_twin_sessions_created_at",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=new_uuid,
    )

    name: Mapped[str] = mapped_column(
        String(MAX_ORGANIZATION_NAME_LENGTH),
        nullable=False,
        default=DEFAULT_ORGANIZATION,
    )

    state: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSON),
        nullable=False,
        default=default_json_object,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=now,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=now,
        onupdate=now,
    )

    version_id: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )

    __mapper_args__ = {
        "version_id_col": version_id,
    }

    def __repr__(self):
        return (
            f"TwinSession("
            f"id={self.id!r}, "
            f"name={self.name!r}, "
            f"version={self.version_id!r})"
        )


class AuditEntry(Base):
    __tablename__ = "advanced_audit_entries"

    __table_args__ = (
        Index(
            "ix_advanced_audit_actor_created",
            "actor",
            "created_at",
        ),
        Index(
            "ix_advanced_audit_action_created",
            "action",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=new_uuid,
    )

    actor: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        default=DEFAULT_ACTOR,
    )

    action: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    details: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSON),
        nullable=False,
        default=default_json_object,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=now,
    )

    def __repr__(self):
        return (
            f"AuditEntry("
            f"id={self.id!r}, "
            f"actor={self.actor!r}, "
            f"action={self.action!r})"
        )


class DataMigrationRun(Base):
    __tablename__ = "data_migration_runs"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=new_uuid,
    )

    migration_name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    source_fingerprint: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    migrated_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )

    skipped_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )

    failed_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )

    error_message: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    details: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSON),
        nullable=False,
        default=default_json_object,
    )
