
"""
CyberLab AI - Incident and Alert Models
File: backend/models/incident.py
"""

from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from sqlalchemy import (
    String,
    Integer,
    DateTime,
    ForeignKey,
    JSON,
    Text,
    Index,
    Boolean,
    UniqueConstraint,
)
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
)

from ..database import Base


def now():
    return datetime.now(timezone.utc)


class InvestigationCase(Base):
    __tablename__ = "investigation_cases"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    severity: Mapped[str] = mapped_column(
        String(20),
        default="medium",
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="open",
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        String(100),
        default="mini_siem",
        nullable=False,
    )

    case_type: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    legacy_source_id: Mapped[str | None] = mapped_column(
        String(200),
        nullable=True,
    )

    assigned_to: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        onupdate=now,
        nullable=False,
    )

    case_metadata: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    # Compatibility field for case evidence.
    evidence: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    alerts: Mapped[list["SecurityAlert"]] = relationship(
        back_populates="case",
    )

    evidence_records: Mapped[list["CaseEvidenceRecord"]] = relationship(
        back_populates="case",
        cascade="all, delete-orphan",
    )

    timeline_entries: Mapped[list["CaseTimelineEntry"]] = relationship(
        back_populates="case",
    )

    response_history: Mapped[list["CaseResponseHistory"]] = relationship(
        back_populates="case",
    )

    reports: Mapped[list["CaseReportRecord"]] = relationship(
        back_populates="case",
    )

    def to_dict(self):
        result = {}

        for column in self.__table__.columns:
            value = getattr(self, column.name)

            if isinstance(value, datetime):
                value = value.isoformat()

            result[column.name] = value

        return result


class CaseEvidenceRecord(Base):
    __tablename__ = "case_evidence"

    id: Mapped[str] = mapped_column(
        String(128),
        primary_key=True,
    )

    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id"),
        nullable=False,
        index=True,
    )

    evidence_type: Mapped[str] = mapped_column(
        String(80),
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    source_record_id: Mapped[str | None] = mapped_column(
        String(200),
        nullable=True,
    )

    source_event_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("security_events.id"),
        nullable=True,
        index=True,
    )

    source_alert_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("security_alerts.id"),
        nullable=True,
        index=True,
    )

    original_timestamp: Mapped[str | None] = mapped_column(
        String(80),
        nullable=True,
    )

    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    finding: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    value: Mapped[dict | list | str | int | float | bool | None] = mapped_column(
        JSON,
        nullable=True,
    )

    severity: Mapped[str] = mapped_column(
        String(20),
        default="info",
        nullable=False,
    )

    provenance: Mapped[dict] = mapped_column(
        "metadata",
        JSON,
        default=dict,
        nullable=False,
    )

    fingerprint: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    integrity_metadata: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    custody_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )

    custody_head_hash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    case: Mapped["InvestigationCase"] = relationship(
        back_populates="evidence_records",
    )

    def to_dict(self):
        observed_at = self.observed_at
        return {
            "id": self.id,
            "case_id": self.case_id,
            "evidence_type": self.evidence_type,
            "source": self.source,
            "source_record_id": self.source_record_id,
            "original_timestamp": self.original_timestamp,
            "observed_at": (
                observed_at.isoformat()
                if observed_at is not None
                else None
            ),
            "finding": self.finding,
            "value": self.value,
            "severity": self.severity,
            "metadata": self.provenance,
            "fingerprint": self.fingerprint,
            "source_event_id": self.source_event_id,
            "source_alert_id": self.source_alert_id,
            "integrity_metadata": self.integrity_metadata,
        }


class EvidenceCustodyRecord(Base):
    __tablename__ = "evidence_custody_records"

    __table_args__ = (
        UniqueConstraint(
            "evidence_id",
            "sequence_number",
            name="uq_evidence_custody_sequence",
        ),
        Index(
            "ix_evidence_custody_evidence_recorded",
            "evidence_id",
            "recorded_at",
        ),
        Index(
            "ix_evidence_custody_case_recorded",
            "case_id",
            "recorded_at",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    sequence_number: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )

    evidence_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("case_evidence.id"),
        nullable=False,
        index=True,
    )

    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id"),
        nullable=False,
        index=True,
    )

    activity_type: Mapped[str] = mapped_column(
        String(80),
        nullable=False,
    )

    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=now,
    )

    actor_label: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
        default="system-unverified",
    )

    actor_verified: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    metadata_json: Mapped[dict] = mapped_column(
        "metadata",
        JSON,
        nullable=False,
        default=dict,
    )

    previous_record_hash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    record_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )


def case_timeline_record_id(
    case_id: str,
    source_record_id: str | None,
    ordinal: int = 0,
) -> str:
    identity = f"{ordinal}:{source_record_id or ''}"
    digest = sha256(
        f"{case_id}\0{identity}".encode("utf-8")
    ).hexdigest()
    return f"TL-{digest}"


class CaseTimelineEntry(Base):
    __tablename__ = "case_timeline_entries"

    __table_args__ = (
        Index(
            "ix_case_timeline_case_recorded",
            "case_id",
            "recorded_at",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(128),
        primary_key=True,
    )

    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id"),
        nullable=False,
        index=True,
    )

    event_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("security_events.id"),
        nullable=True,
        index=True,
    )

    alert_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("security_alerts.id"),
        nullable=True,
        index=True,
    )

    evidence_id: Mapped[str | None] = mapped_column(
        String(128),
        ForeignKey("case_evidence.id"),
        nullable=True,
        index=True,
    )

    source_record_id: Mapped[str | None] = mapped_column(
        String(200),
        nullable=True,
    )

    original_timestamp: Mapped[str | None] = mapped_column(
        String(80),
        nullable=True,
    )

    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    activity_type: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    provenance: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    case: Mapped["InvestigationCase"] = relationship(
        back_populates="timeline_entries",
    )


class CaseResponseHistory(Base):
    __tablename__ = "case_response_history"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id"),
        nullable=False,
        index=True,
    )

    action_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    actor: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True,
    )

    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    details: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    provenance: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    case: Mapped["InvestigationCase"] = relationship(
        back_populates="response_history",
    )


class CaseReportRecord(Base):
    __tablename__ = "case_reports"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id"),
        nullable=False,
        index=True,
    )

    report_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="available",
    )

    generated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    content: Mapped[dict | list | str | None] = mapped_column(
        JSON,
        nullable=True,
    )

    provenance: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    case: Mapped["InvestigationCase"] = relationship(
        back_populates="reports",
    )


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    event_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("security_events.id"),
        nullable=True,
        index=True,
    )

    case_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("investigation_cases.id"),
        nullable=True,
        index=True,
    )

    rule_id: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    severity: Mapped[str] = mapped_column(
        String(20),
        default="medium",
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="new",
        nullable=False,
    )

    confidence: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    # Compatibility field for alert risk.
    risk_score: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    mitre_tactic: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True,
    )

    mitre_technique: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        onupdate=now,
        nullable=False,
    )

    evidence: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
        nullable=False,
    )

    detection_source: Mapped[str] = mapped_column(
        String(100),
        default="rule",
        nullable=False,
    )

    assigned_to: Mapped[str | None] = mapped_column(
        String(150),
        nullable=True,
    )

    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    escalated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    resolution_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    triage_history: Mapped[list] = mapped_column(
        JSON,
        default=list,
        nullable=False,
    )

    case: Mapped["InvestigationCase | None"] = relationship(
        back_populates="alerts",
    )

    def to_dict(self):
        result = {}

        for column in self.__table__.columns:
            value = getattr(self, column.name)

            if isinstance(value, datetime):
                value = value.isoformat()

            result[column.name] = value

        return result
