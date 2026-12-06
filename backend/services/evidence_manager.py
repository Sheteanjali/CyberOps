from __future__ import annotations

import json
import mimetypes
import os
from threading import RLock
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4
from secrets import token_hex

from sqlalchemy import select
from sqlalchemy import text

from ..database import db_session, init_db
from ..models.incident import (
    CaseEvidenceRecord,
    CaseTimelineEntry,
    EvidenceCustodyRecord,
    InvestigationCase,
    case_timeline_record_id,
)
from ..models.event import SecurityEvent


MAX_EVIDENCE_BYTES = 25 * 1024 * 1024
EVIDENCE_ROOT = (
    Path(__file__).resolve().parents[1] / "data" / "evidence"
)

ALLOWED_EXTENSIONS = {
    ".txt",
    ".log",
    ".csv",
    ".json",
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".eml",
    ".pcap",
    ".pcapng",
    ".xml",
    ".html",
    ".md",
}

ALLOWED_CONTENT_TYPES = {
    "text/plain",
    "text/csv",
    "application/json",
    "application/pdf",
    "image/png",
    "image/jpeg",
    "message/rfc822",
    "application/vnd.tcpdump.pcap",
    "application/octet-stream",
    "application/xml",
    "text/xml",
    "text/html",
    "text/markdown",
}

BLOCKED_EXTENSIONS = {
    ".exe",
    ".dll",
    ".bat",
    ".cmd",
    ".com",
    ".scr",
    ".ps1",
    ".sh",
    ".msi",
    ".vbs",
    ".js",
    ".jar",
}

LIFECYCLE_TRANSITIONS = {
    "Registered": ("Under Review", "Verified", "Archived"),
    "Under Review": ("Verified", "Integrity Issue", "Archived"),
    "Verified": ("Under Review", "Integrity Issue", "Archived"),
    "Integrity Issue": ("Under Review", "Verified", "Archived"),
    "Archived": ("Under Review",),
}

_CUSTODY_LOCK = RLock()


def _utc_now():
    return datetime.now(timezone.utc)


def _clean(value, limit=4000):
    if value is None:
        return None
    cleaned = str(value).strip()
    return cleaned[:limit] if cleaned else None


def _canonical_custody_payload(record):
    recorded_at = record.recorded_at
    if isinstance(recorded_at, datetime):
        if recorded_at.tzinfo is None:
            recorded_at = recorded_at.replace(tzinfo=timezone.utc)
        recorded_at = recorded_at.isoformat()
    else:
        recorded_at = None
    return {
        "id": record.id,
        "sequence_number": getattr(record, "sequence_number", 1),
        "evidence_id": record.evidence_id,
        "case_id": record.case_id,
        "activity_type": record.activity_type,
        "description": record.description,
        "recorded_at": recorded_at,
        "actor_label": record.actor_label,
        "actor_verified": bool(record.actor_verified),
        "metadata": record.metadata_json or {},
        "previous_record_hash": record.previous_record_hash,
    }


def _custody_hash(record):
    encoded = json.dumps(
        _canonical_custody_payload(record),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return sha256(encoded).hexdigest()


def _append_custody_impl(
    db,
    *,
    evidence,
    activity_type,
    description,
    actor_label="system-unverified",
    metadata=None,
):
    # A no-op write acquires SQLite's database write lock before
    # sequence/hash selection. It serializes separate sessions/processes.
    db.execute(
        text(
            'UPDATE "case_evidence" '
            'SET "custody_count" = "custody_count" '
            'WHERE "id" = :evidence_id'
        ),
        {"evidence_id": evidence.id},
    )

    latest_sequence = db.scalar(
        select(EvidenceCustodyRecord.sequence_number)
        .where(EvidenceCustodyRecord.evidence_id == evidence.id)
        .order_by(
            EvidenceCustodyRecord.sequence_number.desc(),
            EvidenceCustodyRecord.recorded_at.desc(),
        )
        .limit(1)
    )
    sequence_number = int(latest_sequence or 0) + 1

    latest = db.scalars(
        select(EvidenceCustodyRecord)
        .where(EvidenceCustodyRecord.evidence_id == evidence.id)
        .order_by(
            EvidenceCustodyRecord.sequence_number.desc(),
            EvidenceCustodyRecord.recorded_at.desc(),
        )
        .limit(1)
    ).first()

    recorded_at = _utc_now()
    record = EvidenceCustodyRecord(
        id=f"CUST-{uuid4().hex}",
        sequence_number=sequence_number,
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        activity_type=_clean(activity_type, 80) or "evidence_activity",
        description=_clean(description, 4000) or "Evidence activity",
        recorded_at=recorded_at,
        actor_label=_clean(actor_label, 200) or "system-unverified",
        actor_verified=False,
        metadata_json=metadata or {},
        previous_record_hash=(
            latest.record_hash if latest is not None else None
        ),
        record_hash="",
    )
    db.add(record)
    db.flush()
    record.record_hash = _custody_hash(record)
    evidence.custody_count = sequence_number
    evidence.custody_head_hash = record.record_hash

    timeline_id = case_timeline_record_id(
        evidence.case_id,
        f"custody:{record.id}",
    )
    if db.get(CaseTimelineEntry, timeline_id) is None:
        db.add(
            CaseTimelineEntry(
                id=timeline_id,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                source_record_id=record.id,
                original_timestamp=record.recorded_at.isoformat(),
                recorded_at=record.recorded_at,
                activity_type=f"evidence_{record.activity_type}",
                description=record.description,
                provenance={
                    "origin": "evidence_custody",
                    "actor": record.actor_label,
                    "authenticated": False,
                    "custody_record_id": record.id,
                },
            )
        )
    return record


def _append_custody(db, **kwargs):
    with _CUSTODY_LOCK:
        return _append_custody_impl(db, **kwargs)


def _evidence_metadata(record):
    return record.provenance if isinstance(record.provenance, dict) else {}


def evidence_detail(db, evidence):
    metadata = _evidence_metadata(evidence)
    latest_verification = metadata.get("latest_verification")
    return {
        "id": evidence.id,
        "case_id": evidence.case_id,
        "evidence_id": evidence.source_record_id or evidence.id,
        "name": metadata.get("name") or evidence.finding,
        "type": evidence.evidence_type,
        "description": evidence.finding,
        "source": evidence.source,
        "collection_method": metadata.get("collection_method"),
        "collector_label": metadata.get("collector_label"),
        "collected_at": evidence.original_timestamp,
        "registered_at": evidence.observed_at.isoformat(),
        "original_filename": metadata.get("original_filename"),
        "file_size": metadata.get("file_size"),
        "content_type": metadata.get("content_type"),
        "storage_reference": metadata.get("storage_reference"),
        "sha256": evidence.fingerprint,
        "custody_count": evidence.custody_count,
        "custody_head_hash": evidence.custody_head_hash,
        "integrity_status": (
            evidence.integrity_metadata.get("status")
            if isinstance(evidence.integrity_metadata, dict)
            else "not_verified"
        ),
        "evidence_status": metadata.get("evidence_status", "Registered"),
        "publication_status": metadata.get("publication_status"),
        "latest_verification": latest_verification,
        "source_event_id": evidence.source_event_id,
        "source_alert_id": evidence.source_alert_id,
        "metadata": metadata,
    }


def list_evidence(case_id):
    init_db()
    with db_session() as db:
        if db.get(InvestigationCase, str(case_id).strip()) is None:
            raise LookupError("Case not found.")
        records = db.scalars(
            select(CaseEvidenceRecord)
            .where(CaseEvidenceRecord.case_id == str(case_id).strip())
            .order_by(
                CaseEvidenceRecord.observed_at.desc(),
                CaseEvidenceRecord.id.desc(),
            )
        ).all()
        return [evidence_detail(db, record) for record in records]


def get_evidence(evidence_id):
    init_db()
    with db_session() as db:
        record = db.get(
            CaseEvidenceRecord,
            str(evidence_id).strip(),
        )
        if record is None:
            raise LookupError("Evidence not found.")
        return evidence_detail(db, record)


def register_reference(
    *,
    case_id,
    evidence_name,
    evidence_type,
    description,
    source,
    collection_method=None,
    collector_label=None,
    collected_at=None,
    source_event_id=None,
    source_alert_id=None,
    actor_label="system-unverified",
):
    init_db()
    case_id = str(case_id or "").strip()
    evidence_name = _clean(evidence_name, 255)
    evidence_type = _clean(evidence_type, 80)
    description = _clean(description, 4000)
    source = _clean(source, 200)
    if not case_id:
        raise ValueError("case_id is required.")
    if not evidence_name:
        raise ValueError("Evidence name is required.")
    if not evidence_type:
        raise ValueError("Evidence type is required.")
    if not description:
        raise ValueError("Evidence description is required.")
    if not source:
        raise ValueError("Evidence source is required.")

    with db_session() as db:
        if db.get(InvestigationCase, case_id) is None:
            raise LookupError("Case not found.")
        if source_event_id:
            event = db.get(SecurityEvent, str(source_event_id).strip())
            if event is None:
                raise LookupError("Source event not found.")
            if event.case_id not in (None, case_id):
                raise ValueError("Source event belongs to a different case.")
        if source_alert_id:
            from ..models.incident import SecurityAlert
            alert = db.get(SecurityAlert, str(source_alert_id).strip())
            if alert is None:
                raise LookupError("Source alert not found.")
            if alert.case_id not in (None, case_id):
                raise ValueError("Source alert belongs to a different case.")

        evidence_id = f"EVID-{uuid4().hex[:24].upper()}"
        now = _utc_now()
        evidence = CaseEvidenceRecord(
            id=evidence_id,
            case_id=case_id,
            evidence_type=evidence_type,
            source=source,
            source_record_id=evidence_id,
            source_event_id=str(source_event_id).strip() if source_event_id else None,
            source_alert_id=str(source_alert_id).strip() if source_alert_id else None,
            original_timestamp=_clean(collected_at, 80),
            observed_at=now,
            finding=description,
            value={
                "reference_type": evidence_type,
                "source_event_id": source_event_id,
                "source_alert_id": source_alert_id,
            },
            severity="info",
            provenance={
                "name": evidence_name,
                "collection_method": _clean(collection_method, 500),
                "collector_label": _clean(collector_label, 200),
                "evidence_status": "Registered",
                "storage_type": "reference",
            },
            fingerprint=None,
            integrity_metadata={
                "status": "unavailable",
                "reason": "No uploaded file exists for hashing.",
            },
        )
        db.add(evidence)
        db.flush()
        _append_custody(
            db,
            evidence=evidence,
            activity_type="registered",
            description=f"Evidence {evidence_name} registered as a case reference.",
            actor_label=actor_label,
            metadata={
                "registration_type": "reference",
                "collection_method": evidence.provenance.get("collection_method"),
                "collected_at": evidence.original_timestamp,
            },
        )
        db.flush()
        return evidence_detail(db, evidence)
        return evidence_detail(db, evidence)


def _validate_upload(filename, content_type, size):
    original = _clean(filename, 255) or "unnamed"
    suffix = Path(original).suffix.lower()
    if suffix in BLOCKED_EXTENSIONS:
        raise ValueError("Executable and script file types are not allowed.")
    if suffix not in ALLOWED_EXTENSIONS:
        raise ValueError(
            "Unsupported evidence file type. Allowed: text, logs, CSV, JSON, "
            "PDF, PNG/JPEG, EMl, PCAP/PCAPNG, XML/HTML and Markdown."
        )
    if content_type and content_type.lower() not in ALLOWED_CONTENT_TYPES:
        raise ValueError("Unsupported evidence content type.")
    if size <= 0:
        raise ValueError("Evidence file is empty.")
    if size > MAX_EVIDENCE_BYTES:
        raise ValueError(
            f"Evidence file exceeds the {MAX_EVIDENCE_BYTES // (1024 * 1024)} MB limit."
        )
    guessed, _ = mimetypes.guess_type(original)
    if guessed and content_type and guessed != content_type:
        if content_type not in ("application/octet-stream",):
            raise ValueError("Filename extension and content type do not match.")


def register_file(
    *,
    case_id,
    upload,
    evidence_name,
    evidence_type,
    description,
    source,
    collection_method=None,
    collector_label=None,
    collected_at=None,
    source_event_id=None,
    source_alert_id=None,
    actor_label="system-unverified",
):
    init_db()
    case_id = str(case_id or "").strip()
    if not case_id:
        raise ValueError("case_id is required.")

    original_filename = _clean(upload.filename, 255) or "unnamed"
    evidence_name = _clean(evidence_name, 255)
    evidence_type = _clean(evidence_type, 80)
    description = _clean(description, 4000)
    source = _clean(source, 200)
    if not evidence_name:
        raise ValueError("Evidence name is required.")
    if not evidence_type:
        raise ValueError("Evidence type is required.")
    if not description:
        raise ValueError("Evidence description is required.")
    if not source:
        raise ValueError("Evidence source is required.")
    chunks = []
    total = 0
    while True:
        chunk = upload.file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_EVIDENCE_BYTES:
            raise ValueError(
                f"Evidence file exceeds the {MAX_EVIDENCE_BYTES // (1024 * 1024)} MB limit."
            )
        chunks.append(chunk)
    content = b"".join(chunks)
    content_type = _clean(upload.content_type, 200) or "application/octet-stream"
    _validate_upload(original_filename, content_type, total)

    with db_session() as db:
        if db.get(InvestigationCase, case_id) is None:
            raise LookupError("Case not found.")
        if source_event_id:
            event = db.get(SecurityEvent, str(source_event_id).strip())
            if event is None:
                raise LookupError("Source event not found.")
            if event.case_id not in (None, case_id):
                raise ValueError("Source event belongs to a different case.")
        if source_alert_id:
            from ..models.incident import SecurityAlert
            alert = db.get(SecurityAlert, str(source_alert_id).strip())
            if alert is None:
                raise LookupError("Source alert not found.")
            if alert.case_id not in (None, case_id):
                raise ValueError("Source alert belongs to a different case.")

        digest = sha256(content).hexdigest()
        suffix = Path(original_filename).suffix.lower()
        storage_name = f"{digest}{suffix}"
        EVIDENCE_ROOT.mkdir(parents=True, exist_ok=True)
        temporary = EVIDENCE_ROOT / f".tmp-{token_hex(12)}"
        temporary.write_bytes(content)
        storage_path = EVIDENCE_ROOT / storage_name

        evidence_id = f"EVID-{uuid4().hex[:24].upper()}"
        now = _utc_now()
        evidence = CaseEvidenceRecord(
            id=evidence_id,
            case_id=case_id,
            evidence_type=_clean(evidence_type, 80) or "file",
            source=_clean(source, 200) or "uploaded_file",
            source_record_id=evidence_id,
            source_event_id=str(source_event_id).strip() if source_event_id else None,
            source_alert_id=str(source_alert_id).strip() if source_alert_id else None,
            original_timestamp=_clean(collected_at, 80),
            observed_at=now,
            finding=_clean(description, 4000)
            or f"Uploaded evidence: {original_filename}",
            value={
                "storage_type": "local_file",
                "original_filename": original_filename,
                "sha256": digest,
            },
            severity="info",
            provenance={
                "name": _clean(evidence_name, 255) or original_filename,
                "collection_method": _clean(collection_method, 500),
                "collector_label": _clean(collector_label, 200),
                "original_filename": original_filename,
                "file_size": total,
                "content_type": content_type,
                "storage_reference": storage_name,
                "storage_type": "local_file",
                "evidence_status": "Registered",
                "publication_status": "pending",
            },
            fingerprint=digest,
            integrity_metadata={
                "status": "not_verified",
                "sha256": digest,
                "last_verified_at": None,
                "verification_result": None,
            },
        )
        db.add(evidence)
        db.flush()
        try:
            _append_custody(
                db,
                evidence=evidence,
                activity_type="registered",
                description=f"Evidence file {original_filename} registered.",
                actor_label=actor_label,
                metadata={
                    "registration_type": "file",
                    "original_filename": original_filename,
                    "file_size": total,
                    "sha256": digest,
                    "collected_at": evidence.original_timestamp,
                },
            )
            db.flush()
        except Exception:
            db.rollback()
            temporary.unlink(missing_ok=True)
            raise
        try:
            db.commit()
        except Exception:
            db.rollback()
            temporary.unlink(missing_ok=True)
            raise
        try:
            if not storage_path.exists():
                os.replace(temporary, storage_path)
            elif temporary.exists():
                temporary.unlink(missing_ok=True)
        except Exception as exc:
            temporary.unlink(missing_ok=True)
            with db_session() as reconcile_db:
                persisted = reconcile_db.get(
                    CaseEvidenceRecord,
                    evidence_id,
                )
                if persisted is not None:
                    metadata = _evidence_metadata(persisted)
                    metadata["publication_status"] = "incomplete"
                    metadata["publication_error"] = (
                        "Final evidence file publication failed."
                    )
                    persisted.provenance = metadata
                    persisted.integrity_metadata = {
                        "status": "unavailable",
                        "reason": (
                            "Evidence database/custody records exist, "
                            "but the final stored file could not be published."
                        ),
                        "calculated_sha256": None,
                        "registered_sha256": persisted.fingerprint,
                        "verified_at": _utc_now().isoformat(),
                        "publication_error": str(exc),
                    }
                    _append_custody(
                        reconcile_db,
                        evidence=persisted,
                        activity_type="publication_failed",
                        description=(
                            "Final evidence file publication failed; "
                            "integrity remains unavailable."
                        ),
                        actor_label=actor_label,
                        metadata={
                            "publication_status": "incomplete",
                            "storage_name": storage_name,
                        },
                    )
                    reconcile_db.flush()
            return evidence_detail(reconcile_db, persisted) if persisted is not None else {
                "id": evidence_id,
                "integrity_status": "unavailable",
            }
        with db_session() as published_db:
            persisted = published_db.get(
                CaseEvidenceRecord,
                evidence_id,
            )
            if persisted is not None:
                metadata = _evidence_metadata(persisted)
                metadata["publication_status"] = "published"
                persisted.provenance = metadata
                published_db.flush()
        return evidence_detail(db, evidence)


def verify_integrity(evidence_id, actor_label="system-unverified"):
    init_db()
    with db_session() as db:
        evidence = db.get(
            CaseEvidenceRecord,
            str(evidence_id).strip(),
        )
        if evidence is None:
            raise LookupError("Evidence not found.")
        metadata = _evidence_metadata(evidence)
        if metadata.get("storage_type") != "local_file":
            result = {
                "status": "unavailable",
                "reason": "This evidence is a reference, not an uploaded file.",
                "verified_at": _utc_now().isoformat(),
                "calculated_sha256": None,
                "registered_sha256": evidence.fingerprint,
            }
            evidence.integrity_metadata = result
            metadata["latest_verification"] = result
            evidence.provenance = metadata
            _append_custody(
                db,
                evidence=evidence,
                activity_type="verification_unavailable",
                description="Integrity verification unavailable for reference evidence.",
                actor_label=actor_label,
                metadata=result,
            )
            db.flush()
            return evidence_detail(db, evidence)

        storage_name = metadata.get("storage_reference")
        if not storage_name:
            status = "unavailable"
            reason = "Storage reference is missing."
            calculated = None
        else:
            storage_path = EVIDENCE_ROOT / str(storage_name)
            try:
                resolved = storage_path.resolve(strict=True)
                resolved.relative_to(EVIDENCE_ROOT.resolve())
                calculated = sha256(resolved.read_bytes()).hexdigest()
            except FileNotFoundError:
                status = "unavailable"
                reason = "Stored evidence file is missing."
                calculated = None
            except (PermissionError, OSError, ValueError):
                status = "unavailable"
                reason = "Stored evidence file could not be accessed safely."
                calculated = None
            else:
                registered = evidence.fingerprint
                status = "verified" if calculated == registered else "integrity_mismatch"
                reason = (
                    "Calculated SHA-256 matches the registered hash."
                    if status == "verified"
                    else "Calculated SHA-256 does not match the registered hash."
                )

        verified_at = _utc_now().isoformat()
        result = {
            "status": status,
            "reason": reason,
            "verified_at": verified_at,
            "calculated_sha256": calculated,
            "registered_sha256": evidence.fingerprint,
        }
        evidence.integrity_metadata = result
        metadata["latest_verification"] = result
        evidence.provenance = metadata
        if status == "integrity_mismatch":
            metadata["evidence_status"] = "Integrity Issue"
        elif status == "verified":
            metadata["evidence_status"] = "Verified"
        evidence.provenance = metadata
        _append_custody(
            db,
            evidence=evidence,
            activity_type=(
                "integrity_verified"
                if status == "verified"
                else "integrity_mismatch"
                if status == "integrity_mismatch"
                else "verification_unavailable"
            ),
            description=reason,
            actor_label=actor_label,
            metadata=result,
        )
        db.flush()
        return evidence_detail(db, evidence)


def custody_history(evidence_id):
    init_db()
    with db_session() as db:
        evidence = db.get(
            CaseEvidenceRecord,
            str(evidence_id).strip(),
        )
        if evidence is None:
            raise LookupError("Evidence not found.")
        records = db.scalars(
            select(EvidenceCustodyRecord)
            .where(EvidenceCustodyRecord.evidence_id == evidence.id)
            .order_by(
                EvidenceCustodyRecord.sequence_number.asc(),
                EvidenceCustodyRecord.recorded_at.asc(),
            )
        ).all()
        return [
            {
                "id": record.id,
                "evidence_id": record.evidence_id,
                "case_id": record.case_id,
                "activity_type": record.activity_type,
                "description": record.description,
                "recorded_at": record.recorded_at.isoformat(),
                "actor_label": record.actor_label,
                "actor_verified": bool(record.actor_verified),
                "metadata": record.metadata_json or {},
                "previous_record_hash": record.previous_record_hash,
                "record_hash": record.record_hash,
            }
            for record in records
        ]


def verify_custody_chain(evidence_id):
    init_db()
    with db_session() as db:
        evidence = db.get(
            CaseEvidenceRecord,
            str(evidence_id).strip(),
        )
        if evidence is None:
            raise LookupError("Evidence not found.")
        records = db.scalars(
            select(EvidenceCustodyRecord)
            .where(EvidenceCustodyRecord.evidence_id == evidence.id)
            .order_by(
                EvidenceCustodyRecord.sequence_number.asc(),
                EvidenceCustodyRecord.recorded_at.asc(),
            )
        ).all()
        issues = []
        previous_hash = None
        expected_count = evidence.custody_count
        expected_head = evidence.custody_head_hash
        if expected_count and len(records) == 0:
            issues.append({
                "custody_record_id": None,
                "reason": "Entire custody chain is missing.",
            })
        elif expected_count and len(records) != expected_count:
            issues.append({
                "custody_record_id": None,
                "reason": (
                    f"Custody record count mismatch: "
                    f"expected {expected_count}, found {len(records)}."
                ),
            })
        if expected_head and records and records[-1].record_hash != expected_head:
            issues.append({
                "custody_record_id": records[-1].id,
                "reason": "Stored custody chain head does not match the evidence anchor.",
            })
        for index, record in enumerate(records, start=1):
            calculated = _custody_hash(record)
            if record.sequence_number != index:
                issues.append({
                    "custody_record_id": record.id,
                    "reason": (
                        f"Custody sequence mismatch: "
                        f"expected {index}, found {record.sequence_number}."
                    ),
                })
            if record.previous_record_hash != previous_hash:
                issues.append(
                    {
                        "custody_record_id": record.id,
                        "reason": "Previous-record linkage mismatch.",
                    }
                )
            if record.record_hash != calculated:
                issues.append(
                    {
                        "custody_record_id": record.id,
                        "reason": "Custody record hash mismatch.",
                    }
                )
            previous_hash = record.record_hash
        return {
            "evidence_id": evidence.id,
            "valid": not issues,
            "record_count": len(records),
            "issues": issues,
            "chain_head": (
                records[-1].record_hash if records else None
            ),
            "limitations": [
                "Hash linkage detects database record changes after creation.",
                "It does not protect against a database administrator rewriting all hashes.",
                "It is not a cryptographic signature or externally anchored custody proof.",
            ],
        }


def update_lifecycle(evidence_id, requested_status, actor_label="system-unverified"):
    init_db()
    evidence_id = str(evidence_id).strip()
    requested = _clean(requested_status, 40)
    if requested not in (
        "Registered",
        "Under Review",
        "Verified",
        "Integrity Issue",
        "Archived",
    ):
        raise ValueError("Invalid evidence lifecycle status.")
    with db_session() as db:
        evidence = db.get(CaseEvidenceRecord, evidence_id)
        if evidence is None:
            raise LookupError("Evidence not found.")
        metadata = _evidence_metadata(evidence)
        current = metadata.get("evidence_status", "Registered")
        allowed = LIFECYCLE_TRANSITIONS.get(current, ())
        if requested not in allowed:
            raise ValueError(
                f"Invalid evidence lifecycle transition: {current} -> {requested}."
            )
        metadata["evidence_status"] = requested
        evidence.provenance = metadata
        _append_custody(
            db,
            evidence=evidence,
            activity_type="lifecycle_changed",
            description=f"Evidence lifecycle changed from {current} to {requested}.",
            actor_label=actor_label,
            metadata={"from": current, "to": requested},
        )
        db.flush()
        return evidence_detail(db, evidence)


def add_handling_record(
    evidence_id,
    activity_type,
    description,
    actor_label="system-unverified",
    metadata=None,
):
    init_db()
    with db_session() as db:
        evidence = db.get(
            CaseEvidenceRecord,
            str(evidence_id).strip(),
        )
        if evidence is None:
            raise LookupError("Evidence not found.")
        record = _append_custody(
            db,
            evidence=evidence,
            activity_type=_clean(activity_type, 80) or "handled",
            description=_clean(description, 4000)
            or "Evidence handling activity recorded.",
            actor_label=actor_label,
            metadata=metadata or {},
        )
        db.flush()
        return {
            "id": record.id,
            "sequence_number": record.sequence_number,
            "evidence_id": record.evidence_id,
            "case_id": record.case_id,
            "activity_type": record.activity_type,
            "description": record.description,
            "recorded_at": record.recorded_at.isoformat(),
            "actor_label": record.actor_label,
            "actor_verified": False,
            "metadata": record.metadata_json,
            "previous_record_hash": record.previous_record_hash,
            "record_hash": record.record_hash,
        }


def safe_download_path(evidence_id):
    init_db()
    with db_session() as db:
        evidence = db.get(
            CaseEvidenceRecord,
            str(evidence_id).strip(),
        )
        if evidence is None:
            raise LookupError("Evidence not found.")
        metadata = _evidence_metadata(evidence)
        if metadata.get("storage_type") != "local_file":
            raise ValueError("This evidence is a reference and has no downloadable file.")
        storage_name = _clean(metadata.get("storage_reference"), 255)
        if not storage_name:
            raise FileNotFoundError("Evidence storage reference is missing.")
        root = EVIDENCE_ROOT.resolve()
        candidate = (root / storage_name).resolve(strict=True)
        candidate.relative_to(root)
        if not candidate.is_file():
            raise FileNotFoundError("Stored evidence file is missing.")

        _append_custody(
            db,
            evidence=evidence,
            activity_type="download",
            description="Evidence file download accessed.",
            actor_label="system-unverified",
            metadata={
                "download": "application-controlled",
                "original_filename": metadata.get("original_filename"),
            },
        )
        db.flush()
        return candidate, metadata.get("original_filename") or candidate.name
