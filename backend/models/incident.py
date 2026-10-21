from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import String, Integer, DateTime, ForeignKey, JSON, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from ..database import Base

def now():
    return datetime.now(timezone.utc)

class InvestigationCase(Base):
    __tablename__ = 'investigation_cases'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default='medium', nullable=False)
    status: Mapped[str] = mapped_column(String(30), default='open', nullable=False)
    source: Mapped[str] = mapped_column(String(100), default='mini_siem', nullable=False)
    assigned_to: Mapped[str | None] = mapped_column(String(150), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now, nullable=False)
    case_metadata: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    alerts: Mapped[list['SecurityAlert']] = relationship(back_populates='case')

    def to_dict(self):
        return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in
                ((c.name, getattr(self, c.name)) for c in self.__table__.columns)}

class SecurityAlert(Base):
    __tablename__ = 'security_alerts'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    event_id: Mapped[str | None] = mapped_column(String(36), ForeignKey('security_events.id'), nullable=True, index=True)
    case_id: Mapped[str | None] = mapped_column(String(36), ForeignKey('investigation_cases.id'), nullable=True, index=True)
    rule_id: Mapped[str] = mapped_column(String(100), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default='medium', nullable=False)
    status: Mapped[str] = mapped_column(String(30), default='new', nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    mitre_tactic: Mapped[str | None] = mapped_column(String(150), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    case: Mapped['InvestigationCase | None'] = relationship(back_populates='alerts')

    def to_dict(self):
        return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in
                ((c.name, getattr(self, c.name)) for c in self.__table__.columns)}
