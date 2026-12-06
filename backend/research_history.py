from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from datetime import datetime, timezone
from threading import RLock
from typing import Any
from uuid import uuid4


HISTORY_FILE = (
    Path(__file__).resolve().parent
    / "research_experiment_history.json"
)
_HISTORY_LOCK = RLock()


def _read() -> list[dict[str, Any]]:
    if not HISTORY_FILE.exists():
        return []

    with HISTORY_FILE.open("r", encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, list) or any(
        not isinstance(item, dict) for item in data
    ):
        raise ValueError("Research history has an invalid data format")
    return data


def save_experiment(experiment: dict[str, Any]) -> dict[str, Any]:
    with _HISTORY_LOCK:
        history = _read()
        record = {
            **experiment,
            "experiment_id": f"EXP-{uuid4().hex}",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        history.append(record)

        HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary_path = tempfile.mkstemp(
            prefix=f".{HISTORY_FILE.name}.",
            suffix=".tmp",
            dir=HISTORY_FILE.parent,
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                json.dump(history, file, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary_path, HISTORY_FILE)
        except Exception:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass
            raise
        return record


def get_history() -> list[dict[str, Any]]:
    with _HISTORY_LOCK:
        return _read()


def get_experiment(experiment_id: str) -> dict[str, Any] | None:
    with _HISTORY_LOCK:
        return next(
            (
                experiment
                for experiment in _read()
                if experiment.get("experiment_id") == experiment_id
            ),
            None,
        )


def clear_history() -> None:
    with _HISTORY_LOCK:
        if HISTORY_FILE.exists():
            HISTORY_FILE.unlink()
