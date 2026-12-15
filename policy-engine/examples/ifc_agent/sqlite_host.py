# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""SQLite recall example for the default IFC sensitivity levels."""

import json
import sqlite3
from contextlib import closing, contextmanager
from hashlib import sha256
from pathlib import Path

from agent_control_specification import Decision

LEVELS = ("public", "internal", "confidential", "secret")


def sensitivity(labels):
    if not isinstance(labels, (tuple, list)) or not labels:
        raise ValueError("missing_labels")
    if any(label not in LEVELS for label in labels):
        raise ValueError("invalid_labels")
    return max(map(LEVELS.index, labels))


def evidence(workspace, key, version, labels, content):
    metadata = json.dumps([workspace, key, version, labels], separators=(",", ":"))
    # JSON escapes embedded nulls, so this separator cannot occur in metadata.
    return sha256(metadata.encode() + b"\x00" + content).digest()


class SQLiteSession:
    def __init__(self, heads, reports, workspace):
        self.heads = Path(heads).resolve()
        self.reports = Path(reports).resolve()
        self.workspace = workspace
        if self.heads == self.reports:
            raise ValueError("separate_storage_required")

    @contextmanager
    def _connect(self, *, create=False):
        # Only explicit setup may create files. Never recreate lost trusted state.
        mode = "?mode=rwc" if create else "?mode=rw"
        with closing(sqlite3.connect(self.heads.as_uri() + mode, uri=True)) as db:
            db.execute("ATTACH DATABASE ? AS store", (self.reports.as_uri() + mode,))
            # Atomic commits across attached files require rollback journals.
            for pragma in ("PRAGMA main.journal_mode", "PRAGMA store.journal_mode"):
                if next(db.execute(pragma))[0] != "delete":
                    raise ValueError("rollback_journal_required")
            with db:
                yield db

    def initialize(self):
        """Provision an empty pair of files once, before accepting reports."""
        with self._connect(create=True) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                CREATE TABLE main.heads (
                    workspace TEXT NOT NULL, artifact TEXT NOT NULL,
                    version INTEGER NOT NULL, digest BLOB NOT NULL,
                    PRIMARY KEY (workspace, artifact)
                ) WITHOUT ROWID
            """)
            db.execute("""
                CREATE TABLE store.reports (
                    workspace TEXT NOT NULL, artifact TEXT NOT NULL,
                    version INTEGER NOT NULL, labels TEXT, content BLOB NOT NULL,
                    digest BLOB, PRIMARY KEY (workspace, artifact, version)
                ) WITHOUT ROWID
            """)

    def _read(self, db, key):
        identity = (self.workspace, key)
        head = next(
            db.execute(
                "SELECT version, digest FROM main.heads WHERE workspace = ? AND artifact = ?",
                identity,
            ),
            None,
        )
        row = next(
            db.execute(
                """SELECT version, labels, content, digest FROM store.reports
               WHERE workspace = ? AND artifact = ? ORDER BY version DESC LIMIT 1""",
                identity,
            ),
            None,
        )
        if head is None and row is None:
            return None
        if not head or not row or row[0] != head[0]:
            raise ValueError("version_mismatch")
        version, encoded, content, digest = row
        if encoded is None:
            raise ValueError("missing_labels")
        try:
            labels = json.loads(encoded)
        except (ValueError, TypeError, RecursionError):
            raise ValueError("invalid_labels") from None
        sensitivity(labels)
        if (
            not isinstance(content, bytes)
            or digest != head[1]
            or digest != evidence(*identity, version, labels, content)
        ):
            raise ValueError("digest_mismatch")
        return version, tuple(labels), content

    def save(self, key, content, labels, *, expected_version=0):
        """The host must classify inputs before saving, including copies under new IDs."""
        if not isinstance(content, bytes):
            raise TypeError("content must be bytes")
        if isinstance(labels, list):
            labels = tuple(labels)
        level = sensitivity(labels)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            previous = self._read(db, key)
            current = previous[0] if previous else 0
            if expected_version != current:
                raise ValueError("stale_version")
            if previous and level < sensitivity(previous[1]):
                raise ValueError("sensitivity_downgrade")
            version = current + 1
            identity = (self.workspace, key, version)
            digest = evidence(*identity, labels, content)
            db.execute(
                "INSERT INTO store.reports VALUES (?, ?, ?, ?, ?, ?)",
                (*identity, json.dumps(labels), content, digest),
            )
            db.execute(
                """INSERT INTO main.heads VALUES (?, ?, ?, ?)
                   ON CONFLICT (workspace, artifact) DO UPDATE SET
                   version = excluded.version, digest = excluded.digest""",
                (*identity, digest),
            )
            return version

    def release(self, key, destination, policy, invoke):
        with self._connect() as db:
            db.execute("BEGIN")
            try:
                row = self._read(db, key)
            except ValueError as error:
                return str(error)
        if row is None:
            return "missing_artifact"
        # No open transaction during callbacks. Both see the same immutable bytes.
        _, labels, content = row
        verdict = policy(destination, content, labels)
        if verdict.decision == Decision.ALLOW:
            invoke(destination, content)
        return verdict.reason or verdict.decision.value
