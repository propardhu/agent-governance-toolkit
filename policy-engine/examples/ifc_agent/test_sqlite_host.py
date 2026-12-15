# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Recall through the example manifest after reopening SQLite storage."""

import asyncio
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import pytest
from agent_control_specification import AgentControl, InterventionPoint
from sqlite_host import SQLiteSession, evidence

PUBLIC = b"Weather forecast"
PRIVATE = b"Customer report"


@pytest.fixture
def session(tmp_path):
    def open_session(workspace="team"):
        return SQLiteSession(tmp_path / "heads.db", tmp_path / "reports.db", workspace)

    open_session().initialize()
    return open_session


def evaluate(destination, content, labels):
    control = AgentControl.from_path(str(Path(__file__).with_name("manifest.yaml")))
    snapshot = {
        "ifc": {"source_labels": list(labels)},
        "tool_call": {"name": destination, "args": {"body": content.decode()}},
    }
    return asyncio.run(
        control.evaluate_intervention_point(InterventionPoint.PRE_TOOL_CALL, snapshot)
    ).verdict


def forbidden(*args):
    pytest.fail("Invalid evidence reached policy evaluation or tool invocation")


@pytest.mark.parametrize(
    "key, destination, expected",
    [
        ("private", "public_egress", "ifc_clearance_violation"),
        ("private", "trusted_archive", "allow"),
        ("public", "public_egress", "allow"),
    ],
)
def test_reopen(session, key, destination, expected):
    writer = session()
    reports = {"private": (PRIVATE, "confidential"), "public": (PUBLIC, "public")}
    for name, (body, label) in reports.items():
        verdict = evaluate("trusted_archive", body, (label,))
        writer.save(name, body, verdict.result_labels)
    del writer
    calls = []
    result = session().release(
        key, destination, evaluate, lambda _, data: calls.append(data)
    )
    assert result == expected
    assert calls == ([reports[key][0]] if expected == "allow" else [])


@pytest.mark.parametrize(
    "statement, error",
    [
        ("UPDATE reports SET labels = NULL", "missing_labels"),
        ("UPDATE reports SET labels = '[]'", "missing_labels"),
        ("UPDATE reports SET labels = 'bad'", "invalid_labels"),
        ("""UPDATE reports SET labels = '["unknown"]'""", "invalid_labels"),
        ("""UPDATE reports SET labels = '["public"]'""", "digest_mismatch"),
        ("UPDATE reports SET digest = NULL", "digest_mismatch"),
        ("UPDATE reports SET content = X'01'", "digest_mismatch"),
        ("UPDATE reports SET version = 3 WHERE version = 2", "version_mismatch"),
        ("DELETE FROM reports WHERE version = 2", "version_mismatch"),
    ],
)
def test_reject_corruption(session, statement, error):
    writer = session()
    writer.save("report", PUBLIC, ("public",))
    writer.save("report", PRIVATE, ("confidential",), expected_version=1)
    with closing(sqlite3.connect(writer.reports)) as db, db:
        db.execute(statement)
    assert session().release("report", "public_egress", forbidden, forbidden) == error
    with pytest.raises(ValueError, match=error):
        session().save("report", PUBLIC, ("public",), expected_version=1)


def test_recomputed_digest(session):
    writer = session()
    writer.save("report", PRIVATE, ("confidential",))
    forged = evidence("team", "report", 1, ("public",), PRIVATE)
    with closing(sqlite3.connect(writer.reports)) as db, db:
        db.execute(
            "UPDATE reports SET labels = ?, digest = ?",
            (json.dumps(["public"]), forged),
        )
    assert (
        session().release("report", "public_egress", forbidden, forbidden)
        == "digest_mismatch"
    )


def test_restore_old_reports(session, tmp_path):
    writer = session()
    writer.save("report", PUBLIC, ("public",))
    snapshot = writer.reports.read_bytes()
    writer.save("report", PRIVATE, ("confidential",), expected_version=1)
    writer.reports.write_bytes(snapshot)
    assert (
        session().release("report", "public_egress", forbidden, forbidden)
        == "version_mismatch"
    )
    writer.heads.rename(tmp_path / "unavailable.db")
    with pytest.raises(sqlite3.OperationalError):
        session().release("report", "public_egress", forbidden, forbidden)
    assert not writer.heads.exists()


def test_workspace_and_downgrade(session):
    session().save("report", PRIVATE, ("confidential",))
    other = session("other")
    assert (
        other.release("report", "public_egress", forbidden, forbidden)
        == "missing_artifact"
    )
    assert other.save("report", PUBLIC, ("public",)) == 1
    with pytest.raises(ValueError, match="sensitivity_downgrade"):
        session().save("report", PUBLIC, ("internal",), expected_version=1)


def test_concurrent_writers(session):
    session().save("report", PUBLIC, ("public",))
    ready = Barrier(2, timeout=10)

    def append(body):
        ready.wait()
        try:
            return session().save("report", body, ("confidential",), expected_version=1)
        except ValueError as error:
            return str(error)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert set(pool.map(append, [b"first", b"second"])) == {2, "stale_version"}


def test_atomic_commit(session):
    writer = session()
    writer.save("report", PUBLIC, ("public",))
    with closing(sqlite3.connect(writer.heads)) as db:
        db.execute("""CREATE TRIGGER fail_update BEFORE UPDATE ON heads
                       BEGIN SELECT RAISE(ABORT, 'failed'); END""")
        with pytest.raises(sqlite3.IntegrityError, match="failed"):
            writer.save("report", PRIVATE, ("confidential",), expected_version=1)
        db.execute("DROP TRIGGER fail_update")
    assert session().save("report", PRIVATE, ("confidential",), expected_version=1) == 2


def test_append_during_evaluation(session):
    session().save("report", PUBLIC, ("public",))
    calls = []

    def policy(tool, content, labels):
        assert (content, labels) == (PUBLIC, ("public",))
        session().save("report", PRIVATE, ("confidential",), expected_version=1)
        return evaluate(tool, content, labels)

    assert (
        session().release(
            "report", "public_egress", policy, lambda _, data: calls.append(data)
        )
        == "allow"
    )
    assert calls == [PUBLIC]
    assert (
        session().release("report", "public_egress", evaluate, forbidden)
        == "ifc_clearance_violation"
    )
