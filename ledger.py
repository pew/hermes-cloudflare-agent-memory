"""Content-free ledger of pending remote session deletes and rewind generations."""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable
from pathlib import Path

from tools.memory_tool import MemoryStore
from utils import atomic_json_write

PENDING_FILENAME = "cloudflare-agent-memory-pending.json"

SessionKey = tuple[str, str, str]  # destination ID, profile, session ID
_State = dict[SessionKey, tuple[int, bool]]  # rewind generation, delete pending
_ABSENT = (0, False)

logger = logging.getLogger(__name__)


def _load_delete_state(path: Path) -> _State | None:
    """Read the ledger file; None when it exists but cannot be read or parsed."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None
    rows = value.get("session_deletes") if isinstance(value, dict) else None
    if not isinstance(rows, list):
        return None
    state = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        destination_id = str(row.get("destination_id") or "")
        profile = str(row.get("profile") or "")
        session_id = str(row.get("session_id") or "")
        generation_value = row.get("generation", 0)
        generation = (
            generation_value
            if isinstance(generation_value, int) and not isinstance(generation_value, bool)
            else 0
        )
        pending_value = row.get("pending", True)
        pending = pending_value if isinstance(pending_value, bool) else True
        if (
            len(destination_id) == 64
            and all(char in "0123456789abcdef" for char in destination_id)
            and profile
            and len(profile) <= 100
            and session_id
            and len(session_id) <= 64
            and generation >= 0
        ):
            if pending or generation:
                state[(destination_id, profile, session_id)] = (generation, pending)
    return state


def _persist_delete_state(path: Path, state: _State) -> None:
    rows = []
    for (destination_id, profile, session_id), (generation, pending) in sorted(
        state.items()
    ):
        row = {
            "destination_id": destination_id,
            "profile": profile,
            "session_id": session_id,
            "pending": pending,
        }
        if generation:
            row["generation"] = generation
        rows.append(row)
    atomic_json_write(
        path,
        {"session_deletes": rows},
        mode=0o600,
        sort_keys=True,
    )


class SessionDeleteLedger:
    """Which remote sessions still await deletion, and each session's rewind generation.

    Processes share the ledger through one file. A change that cannot be written
    stays in this process and joins the next successful write.
    """

    def __init__(self, hermes_home: str | Path) -> None:
        self.home = Path(hermes_home)
        self._path = self.home / PENDING_FILENAME
        self._lock = threading.Lock()
        self._state: _State = {}
        self._unsaved: _State = {}
        self._unreadable = False

    def refresh(self) -> None:
        """Pick up changes that other processes wrote."""
        with self._lock:
            self._state = self._merged()

    def is_pending(self, key: SessionKey) -> bool:
        with self._lock:
            return self._state.get(key, _ABSENT)[1]

    def generation(self, key: SessionKey) -> int:
        with self._lock:
            return self._state.get(key, _ABSENT)[0]

    def pending(self) -> set[SessionKey]:
        with self._lock:
            return {key for key, (_generation, pending) in self._state.items() if pending}

    def record_rewind(self, key: SessionKey) -> int:
        """Start the session's next generation with its remote delete pending."""
        entry, _saved = self._change(
            key, lambda generation: (generation + 1, True), "rewind generation"
        )
        return entry[0]

    def add(self, key: SessionKey) -> bool:
        """Mark the session's remote delete pending. False: recorded in this process only."""
        return self._change(key, lambda generation: (generation, True), "pending deletes")[1]

    def remove(self, key: SessionKey) -> bool:
        """Clear the session's pending delete, keeping its generation. False: still pending."""
        return self._change(key, lambda generation: (generation, False), "pending deletes")[1]

    def _change(
        self, key: SessionKey, change: Callable[[int], tuple[int, bool]], what: str
    ) -> tuple[tuple[int, bool], bool]:
        """Apply ``change(generation)`` to one session; return the new entry and whether it was written."""
        with self._lock:
            try:
                with MemoryStore._file_lock(self._path):
                    state = self._merged()
                    entry = change(state.get(key, self._state.get(key, _ABSENT))[0])
                    if entry == _ABSENT:
                        state.pop(key, None)
                    else:
                        state[key] = entry
                    _persist_delete_state(self._path, state)
                    self._unsaved.clear()
                    self._unreadable = False
                    self._state = state
                return entry, True
            except OSError as exc:
                logger.warning(
                    "Cloudflare Agent Memory could not persist %s: %s",
                    what,
                    exc.__class__.__name__,
                )
                entry = change(self._state.get(key, _ABSENT)[0])
                if entry[1]:
                    # A new pending delete must survive the failed write; a cleared one stays pending.
                    self._state[key] = self._unsaved[key] = entry
                return entry, False

    def _merged(self) -> _State:
        loaded = _load_delete_state(self._path)
        if loaded is None and not self._unreadable:
            logger.warning("Cloudflare Agent Memory pending-delete state is unreadable")
        self._unreadable = loaded is None
        # An unreadable file must not erase deletes this process still owes.
        state = dict(self._state) if loaded is None else loaded
        for key, (generation, pending) in self._unsaved.items():
            state[key] = (max(generation, state.get(key, _ABSENT)[0]), pending)
        return state
