"""Persistent graph, digital twin, and audit records."""
from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import String, DateTime, JSON, ForeignKey, Text
from sqlalchemy.orm import Mapped, mapped_column
from ..database import Base

def now():
    return datetime.now(timezone.utc)

class EvidenceLink(Base):
    __tablename__ = 'evidence_links'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    case_id: Mapped[str] = mapped_column(String(36), ForeignKey('investigation_cases.id'), index=True)
    source_event_id: Mapped[str] = mapped_column(String(36), ForeignKey('security_events.id'))
    target_event_id: Mapped[str] = mapped_column(String(36), ForeignKey('security_events.id'))
    reason: Mapped[str] = mapped_column(String(300))
    confidence: Mapped[str] = mapped_column(String(20), default='medium')

class TwinSession(Base):
    __tablename__ = 'twin_sessions'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    name: Mapped[str] = mapped_column(String(150), default='Training Organization')
    state: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)

class AuditEntry(Base):
    __tablename__ = 'advanced_audit_entries'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    actor: Mapped[str] = mapped_column(String(100), default='training_user')
    action: Mapped[str] = mapped_column(String(100))
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
