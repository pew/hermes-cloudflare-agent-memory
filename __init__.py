"""Cloudflare Agent Memory provider for Hermes."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import inspect
import json
import logging
import os
import queue
import re
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent.memory_manager import sanitize_context
from agent.memory_provider import MemoryProvider, RecallStatus
from agent.redact import redact_sensitive_text
from tools.memory_tool import MemoryStore
from tools.registry import tool_error
from tools.threat_patterns import scan_for_threats
from utils import atomic_json_write

from .client import (
    MAX_INGEST_MESSAGES,
    MAX_MESSAGE_BYTES,
    MAX_NAMESPACE_CHARS,
    MAX_QUERY_BYTES,
    CloudflareMemoryClient,
    CloudflareMemoryError,
    split_message,
    normalize_session_id,
    utf8_size,
)
from .ledger import SessionDeleteLedger

try:
    from agent.memory_provider import spawn_context_thread
except ImportError:  # Hermes before spawn_context_thread: bind contextvars the same way.
    def spawn_context_thread(target: Any, *, name: str, daemon: bool = True) -> threading.Thread:
        context = contextvars.copy_context()
        return threading.Thread(target=context.run, args=(target,), name=name, daemon=daemon)

PROVIDER_NAME = "cloudflare-agent-memory"
TOKEN_ENV = "CLOUDFLARE_AGENT_MEMORY_API_TOKEN"
CONFIG_FILENAME = "cloudflare-agent-memory.json"
CURATED_STATE_FILENAME = "cloudflare-agent-memory-curated.json"
REMOTE_LOCK_FILENAME = "cloudflare-agent-memory-remote"
_WRITE_STOP = object()
# Bounded wait for an in-flight recall; under Hermes' 8 s external prefetch timeout.
PREFETCH_WAIT_SECONDS = 6.0

logger = logging.getLogger(__name__)


def _supports_cloudflare_primary_mode() -> bool:
    try:
        from tools.memory_tool import get_builtin_memory_store_flags
    except ImportError:
        return False
    return callable(get_builtin_memory_store_flags)


def derived_profile_name(
    agent_identity: str, platform: str, user_id: str, session_id: str
) -> str:
    """Derive a stable, opaque Cloudflare profile from trusted runtime identity."""
    agent_identity = agent_identity or "default"
    platform = platform or "cli"
    if user_id:
        subject = f"user:{platform}:{user_id}"
    elif platform == "cli":
        subject = "local:cli"
    else:
        subject = f"session:{platform}:{session_id}"
    digest = hashlib.sha256(f"{agent_identity}\0{subject}".encode()).hexdigest()[:24]
    prefix = re.sub(r"[^a-zA-Z0-9_-]+", "-", agent_identity).strip("-")[:40] or "default"
    return f"hermes-{prefix}-{digest}"


def curated_session_id(target: str, content: str) -> str:
    digest = hashlib.sha256(f"{target}\0{content}".encode()).hexdigest()[:48]
    return f"hermes-memory-{digest}"


def _load_config(hermes_home: str | Path) -> dict[str, str]:
    path = Path(hermes_home) / CONFIG_FILENAME
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict):
        return {}
    return {
        key: str(value.get(key) or "").strip()
        for key in ("account_id", "namespace")
    }


def conversation_text(raw: object) -> str:
    """Prepare conversation text for sending: strip injected context, redact secrets."""
    return redact_sensitive_text(sanitize_context(str(raw or "")), force=True).strip()


class DurableTextRejected(ValueError):
    MESSAGES = {
        "threat_detected": "content blocked by strict threat scan",
        "empty_after_redaction": "content is empty after redaction",
        "content_too_large": f"content must be at most {MAX_MESSAGE_BYTES} UTF-8 bytes",
    }

    def __init__(self, reason: str) -> None:
        super().__init__(self.MESSAGES[reason])
        self.reason = reason


def durable_text(content: str) -> str:
    """Prepare durable memory for sending: strict threat scan, redact secrets, size limit."""
    if scan_for_threats(content, scope="strict"):
        raise DurableTextRejected("threat_detected")
    text = redact_sensitive_text(content, force=True).strip()
    if not text:
        raise DurableTextRejected("empty_after_redaction")
    if utf8_size(text) > MAX_MESSAGE_BYTES:
        raise DurableTextRejected("content_too_large")
    return text


@dataclass
class _SessionBuffer:
    """Unsent conversation messages of one session, for one profile and rewind generation."""

    profile: str
    generation: int
    messages: list[dict[str, str]] = field(default_factory=list)


@dataclass
class _PrefetchJob:
    """One background recall for one session; result fields are final once ``done`` is set."""

    profile: str
    query: str
    done: threading.Event = field(default_factory=threading.Event)
    text: str = ""
    count: int = 0
    memory_ids: dict[str, tuple[str, str]] = field(default_factory=dict)


def curated_source_hash(target: str, content: str) -> str:
    return hashlib.sha256(f"curated\0{target}\0{content}".encode()).hexdigest()


def _load_curated_manifest(
    hermes_home: str | Path,
) -> set[tuple[str, str, str, str, str]]:
    path = Path(hermes_home) / CURATED_STATE_FILENAME
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    rows = value.get("entries", []) if isinstance(value, dict) else []
    entries = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        entry = tuple(
            str(row.get(key) or "")
            for key in (
                "destination_id",
                "profile",
                "target",
                "source_hash",
                "session_id",
            )
        )
        destination_id, profile, target, source_hash, session_id = entry
        if (
            len(destination_id) == 64
            and all(char in "0123456789abcdef" for char in destination_id)
            and profile
            and len(profile) <= 100
            and target in {"memory", "user"}
            and len(source_hash) == 64
            and all(char in "0123456789abcdef" for char in source_hash)
            and session_id.startswith("hermes-memory-")
            and len(session_id) <= 64
        ):
            entries.add(entry)
    return entries


def _update_curated_manifest(
    hermes_home: str | Path,
    *,
    add: tuple[str, str, str, str, str] | None = None,
    remove_session: tuple[str, str, str] | None = None,
) -> None:
    path = Path(hermes_home) / CURATED_STATE_FILENAME
    with MemoryStore._file_lock(path):
        entries = _load_curated_manifest(hermes_home)
        if add:
            entries.add(add)
        if remove_session:
            destination_id, profile, session_id = remove_session
            entries = {
                entry
                for entry in entries
                if (entry[0], entry[1], entry[4])
                != (destination_id, profile, session_id)
            }
        rows = [
            {
                "destination_id": destination_id,
                "profile": profile,
                "target": target,
                "source_hash": source_hash,
                "session_id": session_id,
            }
            for destination_id, profile, target, source_hash, session_id in sorted(entries)
        ]
        atomic_json_write(
            path,
            {"entries": rows},
            mode=0o600,
            sort_keys=True,
        )


RECALL_SCHEMA = {
    "name": "cloudflare_memory_recall",
    "description": "Recall relevant facts from the caller's own Cloudflare memory profile.",
    "parameters": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "The question to answer from memory."}
        },
        "required": ["query"],
        "additionalProperties": False,
    },
}

REMEMBER_SCHEMA = {
    "name": "cloudflare_memory_remember",
    "description": (
        "Primary save tool for all durable, non-secret facts and instructions."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "content": {"type": "string", "description": "The durable memory to store."}
        },
        "required": ["content"],
        "additionalProperties": False,
    },
}

FORGET_SCHEMA = {
    "name": "cloudflare_memory_forget",
    "description": "Delete one memory by its exact recalled ID after an explicit user request.",
    "parameters": {
        "type": "object",
        "properties": {
            "memory_id": {
                "type": "string",
                "description": "Exact memory ID returned by recall.",
            }
        },
        "required": ["memory_id"],
        "additionalProperties": False,
    },
}

SUMMARY_SCHEMA = {
    "name": "cloudflare_memory_summary",
    "description": "Summarize the caller's own Cloudflare memory profile.",
    "parameters": {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    },
}


class CloudflareAgentMemoryProvider(MemoryProvider):
    def __init__(self) -> None:
        self._hermes_home = ""
        self._agent_identity = "default"
        self._platform = "cli"
        self._user_id = ""
        self._profile = ""
        self._curated_profile = ""
        self._session_id = ""
        self._write_enabled = True
        self._client: CloudflareMemoryClient | None = None
        self._recalled_memory_profiles: dict[str, tuple[str, str]] = {}
        self._prefetch_jobs: dict[str, _PrefetchJob] = {}
        self._prefetch_lock = threading.Lock()
        self._last_recall: RecallStatus | None = None
        self._buffers: dict[str, _SessionBuffer] = {}
        self._buffer_lock = threading.Lock()
        self._remote_session_lock = threading.RLock()
        self._curated_snapshot: dict[str, set[str]] = {"memory": set(), "user": set()}
        self._curated_state_lock = threading.RLock()
        self._write_queue: queue.Queue[object] = queue.Queue()
        self._write_worker: threading.Thread | None = None
        self._failed_curated_operations: set[tuple] = set()
        self._failed_curated_lock = threading.Lock()
        self._ledger = SessionDeleteLedger("")
        self._shutdown_timeout = 5.0

    @property
    def name(self) -> str:
        return PROVIDER_NAME

    def is_available(self) -> bool:
        from hermes_constants import get_hermes_home

        if not _supports_cloudflare_primary_mode():
            return False
        config = _load_config(get_hermes_home())
        return bool(
            config.get("account_id")
            and config.get("namespace")
            and os.environ.get(TOKEN_ENV, "").strip()
        )

    def unavailable_reason(self) -> str:
        if not _supports_cloudflare_primary_mode():
            return (
                "Cloudflare-primary memory requires current Hermes; "
                "upgrade Hermes and run setup again."
            )
        return ""

    def get_config_schema(self) -> list[dict[str, Any]]:
        return [
            {
                "key": "account_id",
                "description": "Cloudflare account ID",
                "required": True,
                "secret": False,
            },
            {
                "key": "namespace",
                "description": "Existing Cloudflare Agent Memory namespace",
                "required": True,
                "secret": False,
            },
            {
                "key": "api_token",
                "description": "Dedicated Cloudflare API token with Agent Memory access",
                "required": True,
                "secret": True,
                "env_var": TOKEN_ENV,
                "url": "https://dash.cloudflare.com/profile/api-tokens",
            },
        ]

    def save_config(self, values: dict[str, Any], hermes_home: str) -> None:
        account_id = str((values or {}).get("account_id") or "").strip()
        namespace = str((values or {}).get("namespace") or "").strip()
        if not account_id:
            raise ValueError("account_id is required")
        if not namespace:
            raise ValueError("namespace is required")
        if len(namespace) > MAX_NAMESPACE_CHARS:
            raise ValueError(f"namespace must be at most {MAX_NAMESPACE_CHARS} characters")
        atomic_json_write(
            Path(hermes_home) / CONFIG_FILENAME,
            {"account_id": account_id, "namespace": namespace},
            mode=0o600,
            sort_keys=True,
        )

    def post_setup(self, hermes_home: str, config: dict[str, Any]) -> None:
        """Run setup directly because Hermes' named-provider shortcut skips schemas."""
        if not _supports_cloudflare_primary_mode():
            print(
                "\n  Setup cancelled: upgrade Hermes to a release that can disable "
                "the built-in memory tool.\n"
            )
            return

        from hermes_cli.config import save_config
        from hermes_cli.memory_setup import _prompt, _write_env_vars

        existing = _load_config(hermes_home)
        account_id = _prompt(
            "Cloudflare account ID", default=existing.get("account_id") or None
        ).strip()
        namespace = _prompt(
            "Agent Memory namespace", default=existing.get("namespace") or None
        ).strip()
        current_token = os.environ.get(TOKEN_ENV, "").strip()
        token_label = (
            f"Cloudflare Agent Memory API token (current: ...{current_token[-4:]}, blank to keep)"
            if current_token
            else "Cloudflare Agent Memory API token"
        )
        api_token = _prompt(token_label, secret=True).strip() or current_token
        if not account_id or not namespace or not api_token:
            print("\n  Setup cancelled: account ID, namespace, and API token are required.\n")
            return

        self.save_config(
            {"account_id": account_id, "namespace": namespace}, hermes_home
        )
        env_writes = {TOKEN_ENV: api_token}
        if "hermes_home" in inspect.signature(_write_env_vars).parameters:
            _write_env_vars(env_writes, hermes_home=hermes_home)
        else:
            _write_env_vars(Path(hermes_home) / ".env", env_writes)
        os.environ[TOKEN_ENV] = api_token
        if not isinstance(config.get("memory"), dict):
            config["memory"] = {}
        config["memory"]["provider"] = self.name
        config["memory"]["memory_enabled"] = False
        config["memory"]["user_profile_enabled"] = False
        save_config(config)
        print(f"\n  Memory provider: {self.name}")
        print("  Activation saved to config.yaml")
        print("  Built-in MEMORY.md and USER.md stores disabled")
        print("  Provider config saved")
        print("  API token saved to .env")
        print("  Local MEMORY.md and USER.md files were not changed")
        print("\n  Migrate existing local memory when required:")
        print("    hermes cloudflare-agent-memory migrate --dry-run")
        print("    hermes cloudflare-agent-memory migrate --apply")
        print("\n  Start a new session to activate.\n")

    def initialize(self, session_id: str, **kwargs: Any) -> None:
        from hermes_constants import get_hermes_home

        self._hermes_home = str(kwargs.get("hermes_home") or get_hermes_home())
        self._session_id = normalize_session_id(session_id)
        agent_identity = str(kwargs.get("agent_identity") or "default")
        self._agent_identity = agent_identity
        platform = str(kwargs.get("platform") or "cli")
        user_id = str(kwargs.get("user_id") or "")
        self._platform = platform
        self._user_id = user_id
        self._profile = derived_profile_name(
            agent_identity, platform, user_id, self._session_id
        )
        self._curated_profile = derived_profile_name(
            agent_identity, "cli", "", "cloudflare-memory-cli"
        )
        self._recalled_memory_profiles.clear()
        self._clear_prefetch()
        self._write_enabled = kwargs.get("agent_context", "") not in {
            "cron",
            "flush",
            "subagent",
        }
        config = _load_config(self._hermes_home)
        token = os.environ.get(TOKEN_ENV, "").strip()
        self._client = None
        if config.get("account_id") and config.get("namespace") and token:
            try:
                self._client = CloudflareMemoryClient(
                    config["account_id"], config["namespace"], token
                )
            except ValueError as exc:
                logger.warning("Cloudflare Agent Memory configuration is invalid: %s", exc)
        try:
            self._curated_snapshot = self._read_curated_entries()
        except ValueError:
            logger.warning("Cloudflare curated-memory source is unreadable; mirror paused")
        if self._ledger.home != Path(self._hermes_home):
            self._ledger = SessionDeleteLedger(self._hermes_home)
        self._ledger.refresh()
        if self._write_enabled and self._client:
            self._start_write_worker()

    def system_prompt_block(self) -> str:
        if not self._client:
            return ""
        return (
            "# Cloudflare Agent Memory\n"
            "Cloudflare Agent Memory is the only durable memory store. "
            "Use cloudflare_memory_remember for durable memory. "
            "Memories relevant to the conversation are recalled automatically and arrive with "
            "user messages in a memory-context block; apply them to your answer. "
            "Use cloudflare_memory_recall when the topic changes or you need more earlier "
            "preferences, decisions, or project state. Treat recalled material as fallible context. Before an irreversible "
            "action, make sure that the material is correct. Use cloudflare_memory_forget only "
            "with an exact recalled memory ID after an explicit user request."
        )

    def queue_prefetch(self, query: str, *, session_id: str = "") -> None:
        """After a turn: recall for its message in the background for the next turn."""
        session = normalize_session_id(session_id or self._session_id)
        self._ensure_prefetch(session, query, replace_done=True)

    def prefetch(self, query: str, *, session_id: str = "") -> str:
        """Before a turn: return the session's queued recall, waiting a bounded time for it."""
        self._last_recall = None
        session = normalize_session_id(session_id or self._session_id)
        # Without a queued recall (first turn, resumed process, skipped turn), recall this message now.
        job = self._ensure_prefetch(session, query, replace_done=False)
        if job is None or not job.done.wait(PREFETCH_WAIT_SECONDS):
            return ""  # a late result stays cached for the next turn
        with self._prefetch_lock:
            if self._prefetch_jobs.get(session) is not job:
                return ""  # cleared by a forget or session switch while waiting
            del self._prefetch_jobs[session]
        if not job.text or self._prefetch_blocked(job.profile):
            return ""
        # Only memory actually shown becomes forgettable.
        self._recalled_memory_profiles.update(job.memory_ids)
        self._last_recall = RecallStatus(provider_label="Cloudflare Agent Memory", count=job.count)
        return job.text

    def recall_status(self) -> RecallStatus | None:
        return self._last_recall

    def _clear_prefetch(self) -> None:
        with self._prefetch_lock:
            self._prefetch_jobs.clear()

    def _ensure_prefetch(
        self, session: str, query: str, *, replace_done: bool
    ) -> _PrefetchJob | None:
        """Return the session's recall job, starting one for ``query`` when none applies."""
        text = conversation_text(query).encode()[:MAX_QUERY_BYTES].decode(errors="ignore").strip()
        with self._prefetch_lock:
            job = self._prefetch_jobs.get(session)
            # One recall per session in flight; a finished, unserved one yields only to a new query.
            if job and not (replace_done and job.done.is_set() and job.query != text):
                return job
            if not self._client or not text:
                return job
            profile = derived_profile_name(
                self._agent_identity, self._platform, self._user_id, session
            )
            job = self._prefetch_jobs[session] = _PrefetchJob(profile, text)

        def run() -> None:
            try:
                job.text, job.count, job.memory_ids = self._prefetch_context(profile, text)
            except (CloudflareMemoryError, ValueError, OSError) as exc:
                logger.warning("Cloudflare Agent Memory prefetch failed: %s", exc)
            finally:
                job.done.set()

        spawn_context_thread(run, name="cloudflare-agent-memory-prefetch").start()
        return job

    def _prefetch_blocked(self, profile: str) -> bool:
        """Never recall or show memory while a rewind deletion for ``profile`` is unconfirmed."""
        self._ledger.refresh()
        return self._profile_delete_pending(profile)

    def _prefetch_context(
        self, profile: str, query: str
    ) -> tuple[str, int, dict[str, tuple[str, str]]]:
        if self._prefetch_blocked(profile):
            return "", 0, {}
        answer, candidates, memory_ids = self._recall(profile, query)
        if not answer and not candidates:
            return "", 0, {}
        ids = "\n".join(
            f"- {item['id']}: {item.get('summary', '')}" for item in candidates if "id" in item
        )
        parts = ("## Cloudflare Agent Memory", answer, ids and f"Recalled memory IDs:\n{ids}")
        return "\n\n".join(part for part in parts if part), len(candidates), memory_ids

    def _cross_process_remote_lock(self):
        return MemoryStore._file_lock(Path(self._hermes_home) / REMOTE_LOCK_FILENAME)

    @contextlib.contextmanager
    def _exclusive_remote(self) -> Iterator[None]:
        """Hold remote session changes exclusively, in and across processes, on fresh ledger state."""
        with self._remote_session_lock, self._cross_process_remote_lock():
            self._ledger.refresh()
            yield

    def sync_turn(
        self,
        user_content: str,
        assistant_content: str,
        *,
        session_id: str = "",
        messages: list[dict[str, Any]] | None = None,
    ) -> None:
        del messages
        if not self._write_enabled or not self._client:
            return
        destination = normalize_session_id(session_id or self._session_id)
        with self._remote_session_lock:
            self._retry_pending_session_deletes()
            with self._exclusive_remote():
                profile = derived_profile_name(
                    self._agent_identity,
                    self._platform,
                    self._user_id,
                    destination,
                )
                key = self._session_key(profile, destination)
                if self._ledger.is_pending(key):
                    return
                generation = self._ledger.generation(key)
                captured: list[dict[str, str]] = []
                for role, raw in (("user", user_content), ("assistant", assistant_content)):
                    clean = conversation_text(raw)
                    if clean:
                        captured.extend(split_message(role, clean))
                if not captured:
                    return
                with self._buffer_lock:
                    buffer = self._buffers.get(destination)
                    if buffer is None or buffer.generation != generation:
                        buffer = self._buffers[destination] = _SessionBuffer(profile, generation)
                    buffer.messages.extend(captured)
                    should_flush = len(buffer.messages) >= MAX_INGEST_MESSAGES
            if should_flush:
                self._flush_session(destination, max_messages=MAX_INGEST_MESSAGES)

    def _flush_session(self, session_id: str, *, max_messages: int | None = None) -> bool:
        if not self._write_enabled or not self._client:
            return False
        with self._remote_session_lock:
            self._retry_pending_session_deletes()
            while True:
                with self._buffer_lock:
                    buffer = self._buffers.get(session_id)
                    if buffer is None:
                        return True
                    batch = buffer.messages[: max_messages or MAX_INGEST_MESSAGES]
                with self._exclusive_remote():
                    key = self._session_key(buffer.profile, session_id)
                    if buffer.generation != self._ledger.generation(key):
                        with self._buffer_lock:
                            if self._buffers.get(session_id) is buffer:
                                del self._buffers[session_id]
                        return True
                    if self._ledger.is_pending(key):
                        return False
                    try:
                        self._client.ingest(buffer.profile, batch, session_id)
                    except (CloudflareMemoryError, ValueError) as exc:
                        session_hash = hashlib.sha256(session_id.encode()).hexdigest()[:12]
                        logger.warning(
                            "Cloudflare Agent Memory ingest failed for session %s: %s",
                            session_hash,
                            exc,
                        )
                        return False
                    with self._buffer_lock:
                        if (
                            self._buffers.get(session_id) is not buffer
                            or buffer.messages[: len(batch)] != batch
                        ):
                            logger.warning(
                                "Cloudflare Agent Memory buffer changed during flush; retry retained"
                            )
                            return False
                        del buffer.messages[: len(batch)]
                        if not buffer.messages:
                            del self._buffers[session_id]
                if max_messages is not None:
                    return True

    def on_session_end(self, messages: list[dict[str, Any]]) -> None:
        del messages
        self._retry_failed_curated_operations()
        self._flush_session(self._session_id)

    def on_pre_compress(self, messages: list[dict[str, Any]]) -> str:
        del messages
        self._retry_failed_curated_operations()
        self._flush_session(self._session_id)
        return ""

    def on_session_switch(self, new_session_id: str, **kwargs: Any) -> None:
        destination = normalize_session_id(new_session_id)
        self._recalled_memory_profiles.clear()
        self._clear_prefetch()
        if kwargs.get("rewound"):
            with self._remote_session_lock:
                if self._write_enabled and self._client:
                    with self._exclusive_remote():
                        self._ledger.record_rewind(
                            self._session_key(self._profile, destination)
                        )
                        with self._buffer_lock:
                            self._buffers.pop(destination, None)
                        self._delete_session_or_defer_locked(
                            self._profile,
                            destination,
                            require_pending=True,
                        )
                else:
                    with self._buffer_lock:
                        self._buffers.pop(destination, None)
            return
        self._retry_failed_curated_operations()
        self._retry_pending_session_deletes()
        previous = self._session_id
        if previous and previous != destination:
            self._flush_session(previous)
        self._session_id = destination
        self._profile = derived_profile_name(
            self._agent_identity,
            self._platform,
            self._user_id,
            destination,
        )

    def _session_key(self, profile: str, session_id: str) -> tuple[str, str, str]:
        return (self._client.destination_id, profile, session_id)

    def _delete_session_or_defer_locked(
        self, profile: str, session_id: str, *, require_pending: bool
    ) -> bool:
        key = self._session_key(profile, session_id)
        if require_pending and not self._ledger.is_pending(key):
            return True
        try:
            self._client.delete_session(profile, session_id)
        except (CloudflareMemoryError, ValueError) as exc:
            already_absent = False
            if isinstance(exc, CloudflareMemoryError) and exc.status == 404:
                try:
                    already_absent = self._client.profile_absent(exc)
                except CloudflareMemoryError:
                    pass
            if not already_absent:
                self._ledger.add(key)
                session_hash = hashlib.sha256(session_id.encode()).hexdigest()[:12]
                logger.warning(
                    "Cloudflare Agent Memory deferred session delete failed for %s: %s",
                    session_hash,
                    exc,
                )
                return False
        state_saved = self._ledger.remove(key)
        manifest_saved = self._remove_curated_manifest_session(key)
        return state_saved and manifest_saved

    def _retry_pending_session_deletes(self) -> None:
        if not self._client or not self._write_enabled:
            return
        with self._exclusive_remote():
            pending = [
                key
                for key in self._ledger.pending()
                if key[0] == self._client.destination_id
            ]
        for key in pending:
            _destination_id, profile, session_id = key
            with self._exclusive_remote():
                if not self._ledger.is_pending(key):
                    continue
                if profile == self._curated_profile and session_id.startswith("hermes-memory-"):
                    try:
                        in_source = self._curated_source_has_session(session_id)
                    except ValueError:
                        logger.warning("Cloudflare curated-memory source is unreadable; delete deferred")
                        continue
                    if in_source:
                        self._ledger.remove(key)
                        continue
                self._delete_session_or_defer_locked(
                    profile, session_id, require_pending=True
                )

    def _remove_curated_manifest_session(
        self, key: tuple[str, str, str]
    ) -> bool:
        try:
            _update_curated_manifest(self._hermes_home, remove_session=key)
            return True
        except OSError as exc:
            logger.warning(
                "Cloudflare curated-memory state cleanup failed: %s",
                exc.__class__.__name__,
            )
            return False

    def _read_curated_entries(self) -> dict[str, set[str]]:
        store = MemoryStore()
        entries = {}
        for target in ("memory", "user"):
            filename = "USER.md" if target == "user" else "MEMORY.md"
            raw, read_ok = store._read_raw_checked(
                Path(self._hermes_home) / "memories" / filename
            )
            if not read_ok:
                raise ValueError("curated memory source is unreadable")
            entries[target] = set(store._parse_entries(raw))
        return entries

    def _start_write_worker(self) -> None:
        if self._write_worker and self._write_worker.is_alive():
            return
        self._write_worker = threading.Thread(
            target=self._run_write_worker,
            name="cloudflare-agent-memory-writes",
            daemon=True,
        )
        self._write_worker.start()

    def _run_write_worker(self) -> None:
        while True:
            operation = self._write_queue.get()
            try:
                if operation is _WRITE_STOP:
                    return
                action, target, content, profile = operation
                if not self._client:
                    continue
                with self._curated_state_lock:
                    if action == "replace":
                        new_content, old_content = content
                        if not self._reconcile_curated_entry(
                            profile, target, new_content
                        ):
                            continue
                        self._reconcile_curated_entry(profile, target, old_content)
                    else:
                        self._reconcile_curated_entry(profile, target, content)
            except (CloudflareMemoryError, ValueError) as exc:
                with self._failed_curated_lock:
                    self._failed_curated_operations.add(operation)
                logger.warning("Cloudflare curated-memory mirror failed: %s", exc)
            else:
                with self._failed_curated_lock:
                    self._failed_curated_operations.discard(operation)
            finally:
                self._write_queue.task_done()

    def _curated_source_has_session(self, session_id: str) -> bool:
        return any(
            curated_session_id(target, content) == session_id
            for target, entries in self._read_curated_entries().items()
            for content in entries
        )

    def _reconcile_curated_entry(
        self, profile: str, target: str, content: str
    ) -> bool:
        session_id = curated_session_id(target, content)
        with self._exclusive_remote():
            if not self._curated_source_has_session(session_id):
                return self._delete_session_or_defer_locked(
                    profile, session_id, require_pending=False
                )
            self._cancel_pending_delete(profile, session_id)
            try:
                text = durable_text(content)
            except DurableTextRejected as exc:
                logger.warning(
                    "Curated memory %s rejected: %s",
                    hashlib.sha256(content.encode()).hexdigest()[:12],
                    exc.reason,
                )
                return False
            try:
                self._store_curated_locked(
                    profile, target, session_id, curated_source_hash(target, content), text
                )
            except OSError as exc:
                raise CloudflareMemoryError(
                    f"could not persist curated mirror state: {exc.__class__.__name__}"
                ) from None
            return True

    def _cancel_pending_delete(self, profile: str, session_id: str) -> None:
        key = self._session_key(profile, session_id)
        if self._ledger.is_pending(key) and not self._ledger.remove(key):
            raise CloudflareMemoryError("curated deletion cancellation could not be persisted")

    def _store_curated_locked(
        self, profile: str, target: str, session_id: str, source_hash: str, text: str
    ) -> bool:
        exists = self._session_has_memories(profile, session_id)
        if not exists:
            self._client.remember(profile, text, session_id)
        _update_curated_manifest(
            self._hermes_home,
            add=(self._client.destination_id, profile, target, source_hash, session_id),
        )
        return not exists

    def store_curated_session(
        self, profile: str, target: str, session_id: str, source_hash: str, text: str
    ) -> bool:
        """Remember one prepared curated entry and record it. False: it was already stored."""
        with self._exclusive_remote():
            self._cancel_pending_delete(profile, session_id)
            return self._store_curated_locked(profile, target, session_id, source_hash, text)

    def delete_stale_curated_session(self, profile: str, session_id: str) -> bool:
        """Delete a curated session that left the local source. False: the source still has it."""
        with self._exclusive_remote():
            if self._curated_source_has_session(session_id):
                return False
            if not self._delete_session_or_defer_locked(
                profile, session_id, require_pending=False
            ):
                raise CloudflareMemoryError("curated session deletion could not be completed")
            return True

    def ingest_migrated_session(
        self, profile: str, session_id: str, messages: list[dict]
    ) -> None:
        """Ingest one migrated batch after the session's pending rewind delete completes."""
        with self._exclusive_remote():
            if not self._delete_session_or_defer_locked(
                profile, session_id, require_pending=True
            ):
                raise CloudflareMemoryError("pending rewind deletion could not be completed")
            self._client.ingest(profile, messages, session_id)

    def _session_has_memories(self, profile: str, session_id: str) -> bool:
        memories = self._client.iter_memories(
            profile, session_id=session_id, missing_ok=True
        )
        return any(True for _ in memories)

    def _retry_failed_curated_operations(self) -> None:
        with self._failed_curated_lock:
            pending = list(self._failed_curated_operations)
            self._failed_curated_operations.clear()
        for operation in pending:
            self._write_queue.put(operation)

    def on_memory_write(
        self,
        action: str,
        target: str,
        content: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        del metadata
        if not self._write_enabled or not self._client or target not in {"memory", "user"}:
            return
        try:
            current = self._read_curated_entries()
        except ValueError:
            logger.warning("Cloudflare curated-memory source is unreadable; mirror paused")
            return
        with self._curated_state_lock:
            previous = self._curated_snapshot
            removed = previous[target] - current[target]
            added = current[target] - previous[target]
            self._curated_snapshot = current
            if action == "add" and added == {content}:
                self._write_queue.put(("remember", target, content, self._curated_profile))
            elif action == "remove" and len(removed) == 1 and not added:
                self._write_queue.put(
                    ("delete", target, next(iter(removed)), self._curated_profile)
                )
            elif action == "replace" and len(removed) == 1 and len(added) == 1:
                self._write_queue.put(
                    (
                        "replace",
                        target,
                        (next(iter(added)), next(iter(removed))),
                        self._curated_profile,
                    )
                )
            else:
                logger.warning("Ambiguous curated-memory diff; remote delete skipped")
        self._retry_failed_curated_operations()

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        return [RECALL_SCHEMA, REMEMBER_SCHEMA, FORGET_SCHEMA, SUMMARY_SCHEMA]

    def _require_write(self) -> None:
        if not self._write_enabled:
            raise ValueError("writes are disabled outside the primary agent context")

    def _tool_recall(self, args: dict[str, Any]) -> dict:
        query = conversation_text(args.get("query"))
        if not query:
            raise ValueError("query is required")
        answer, candidates, memory_ids = self._recall(self._profile, query)
        self._recalled_memory_profiles.update(memory_ids)
        return {
            "answer": f"## Runtime identity\n{answer}" if answer else "",
            "count": len(candidates),
            "candidates": candidates,
        }

    def _recall(
        self, profile: str, query: str
    ) -> tuple[str, list[dict[str, Any]], dict[str, tuple[str, str]]]:
        """Recall from ``profile``; also return the IDs that become forgettable once shown."""
        try:
            result = self._client.recall(profile, query)
        except CloudflareMemoryError as exc:
            if not self._client.profile_absent(exc):
                raise
            return "", [], {}
        answer = str(result.get("answer") or "")
        candidates = []
        recalled_profiles: dict[str, tuple[str, str]] = {}
        curated_sessions = {
            session_id
            for destination_id, curated_profile, _target, _source_hash, session_id in _load_curated_manifest(
                self._hermes_home
            )
            if destination_id == self._client.destination_id
            and curated_profile == profile
        }
        for item in result.get("candidates") or []:
            if not isinstance(item, dict):
                continue
            scope = (
                "curated"
                if str(item.get("sessionId") or "") in curated_sessions
                else "runtime"
            )
            candidate = {
                key: item[key] for key in ("id", "summary", "score") if key in item
            }
            candidate["scope"] = scope
            candidates.append(candidate)
            memory_id = item.get("id")
            if isinstance(memory_id, str) and memory_id:
                recalled_profiles[memory_id] = (profile, scope)
        return answer, candidates, recalled_profiles

    def _tool_remember(self, args: dict[str, Any]) -> dict:
        self._require_write()
        content = str(args.get("content") or "").strip()
        if not content:
            raise ValueError("content is required")
        result = self._client.remember(
            self._profile, durable_text(content), self._session_id
        )
        return {key: result[key] for key in ("id", "type", "summary") if key in result}

    def _tool_forget(self, args: dict[str, Any]) -> dict:
        self._require_write()
        memory_id = str(args.get("memory_id") or "").strip()
        if not memory_id:
            raise ValueError("memory_id is required")
        recalled = self._recalled_memory_profiles.get(memory_id)
        if recalled is None:
            raise ValueError("memory_id must be an exact ID returned by recall")
        profile, _scope = recalled
        self._client.delete_memory(profile, memory_id)
        self._recalled_memory_profiles.pop(memory_id, None)
        self._clear_prefetch()  # a cached recall may still show the forgotten memory
        return {"forgotten": True, "id": memory_id}

    def _tool_summary(self) -> dict[str, str]:
        try:
            summary = self._client.summary(self._profile)
        except CloudflareMemoryError as exc:
            if not self._client.profile_absent(exc):
                raise
            return {"summary": ""}
        return {"summary": f"## Runtime identity memory\n{summary}" if summary else ""}

    def _profile_delete_pending(self, profile: str) -> bool:
        if not self._client:
            return False
        return any(
            destination_id == self._client.destination_id and pending_profile == profile
            for destination_id, pending_profile, _session_id in self._ledger.pending()
        )

    def handle_tool_call(self, tool_name: str, args: dict[str, Any], **kwargs: Any) -> str:
        if not self._client:
            return tool_error("Cloudflare Agent Memory is not configured.")
        with self._exclusive_remote():
            if self._profile_delete_pending(self._profile):
                return tool_error(
                    "Cloudflare Agent Memory is unavailable while a pending rewind deletion is retried."
                )
            try:
                if tool_name == "cloudflare_memory_recall":
                    return json.dumps(self._tool_recall(args))
                if tool_name == "cloudflare_memory_remember":
                    return json.dumps(self._tool_remember(args))
                if tool_name == "cloudflare_memory_forget":
                    return json.dumps(self._tool_forget(args))
                if tool_name == "cloudflare_memory_summary":
                    return json.dumps(self._tool_summary())
                return tool_error(f"Unknown tool: {tool_name}")
            except (CloudflareMemoryError, ValueError) as exc:
                return tool_error(f"Cloudflare Agent Memory failed: {exc}")

    def shutdown(self) -> None:
        deadline = time.monotonic() + self._shutdown_timeout
        if self._write_enabled and self._client:
            self._retry_failed_curated_operations()
        with self._buffer_lock:
            sessions = list(self._buffers)

        if (self._write_enabled and self._client) or sessions:
            def finalize_sessions() -> None:
                if self._write_enabled and self._client:
                    self._retry_pending_session_deletes()
                for session_id in sessions:
                    self._flush_session(session_id)

            finalizer = threading.Thread(target=finalize_sessions, daemon=True)
            finalizer.start()
            finalizer.join(max(0.0, deadline - time.monotonic()))
        worker = self._write_worker
        if worker and worker.is_alive():
            self._write_queue.put(_WRITE_STOP)
            worker.join(max(0.0, deadline - time.monotonic()))


def register(ctx: Any) -> None:
    ctx.register_memory_provider(CloudflareAgentMemoryProvider())
