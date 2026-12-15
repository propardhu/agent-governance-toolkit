# Information flow control example

This Rust example uses `AgentControl::from_path` with a Rego policy bundle and no annotators. It enforces a no write down label policy at `pre_tool_call` by comparing `snapshot.ifc.source_labels` with the projected tool clearance.

## Threat or governance need

A host that tracks data provenance needs a deterministic sink check before data leaves the agent through a tool. ACS stays stateless. The host supplies source labels on each call, and the policy returns `result_labels` for the host to persist with produced data.

## Run

```sh
cargo run -p agent_control_specification --example ifc_agent --quiet
```

`opa` must be available on `PATH`.

## Expected verdicts

Public data sent to `public_egress` allows. The propagated public label then allows into `trusted_archive`. Confidential data sent to `public_egress` denies with `ifc_clearance_violation`.

## Reopen a report with SQLite

The [Python example](sqlite_host.py) keeps persistence in the host. Run the
[tests](test_sqlite_host.py) from the repository root with the native Python
SDK, pytest and OPA installed.

```sh
AGENT_CONTROL_REQUIRE_OPA=1 python -m pytest -q policy-engine/examples/ifc_agent/test_sqlite_host.py
```

Provision two local files once with `session.initialize()`. Keep the current
version and digest for each workspace and report ID in a separately protected
database. The reports database holds the immutable versions. Both files use
SQLite's default DELETE journal mode so a single transaction can update both.
Opening a session never recreates missing files.

Run this snippet from the example directory. It uses a temporary directory
for both files to demonstrate the API.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from sqlite_host import SQLiteSession
from test_sqlite_host import evaluate, forbidden

storage = TemporaryDirectory()
heads_path = Path(storage.name) / "heads.db"
reports_path = Path(storage.name) / "reports.db"
writer = SQLiteSession(heads_path, reports_path, "team")
writer.initialize()
version = writer.save("report", b"Forecast", ("public",))
writer.save("report", b"Results", ("confidential",), expected_version=version)

reader = SQLiteSession(heads_path, reports_path, "team")
assert reader.release("report", "public_egress", evaluate, forbidden) == "ifc_clearance_violation"
storage.cleanup()
```

The tests supply the policy callback `evaluate` and a tool that fails if called.
The host invokes the tool with
the same verified bytes only on allow. A concurrent append affects the next
read. Stale writers and rewrites that lower the maximum sensitivity under
the default IFC policy fail before either file changes.

### Trust assumptions

- The host authenticates the workspace and classifies each input. Saving
  confidential bytes under a new ID with a public label is accepted. The
  example cannot infer sensitivity or inheritance from the bytes.
- SHA-256 binds the workspace, ID, version, labels and content. Recall checks
  the latest report against the protected version and digest. Rewriting
  labels, deleting the latest row or restoring an old reports file blocks
  release even if the remaining report has a valid digest.
- The host must protect the current version database independently and trust
  the database schemas and local filesystem. Restoring both files together
  or changing both copies of the evidence defeats rollback detection.
  Database errors propagate to the caller and must stop release.

## Where to look

`manifest.yaml` declares tool clearances and the `pre_tool_call` target. `policy/ifc_agent.rego` imports `policy/lib/ifc.rego`. `demo.rs` shows host label propagation and zero configuration construction.
