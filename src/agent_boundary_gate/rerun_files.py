"""The `plan-rerun` command: plan a verification rerun from files, and write it to files.

`plan_rerun` is pure. This module is the thin edge around it: it reads the finding, the
original dispatch and the original decision from regular files, calls `plan_rerun`, and
writes the rerun dispatch and the plan into a new directory. It starts nothing, reads no
clock (the window is on the command line), signs nothing and never overwrites a file.
"""

import json
import os
from datetime import datetime
from pathlib import Path

from agent_boundary_gate.contracts import Dispatch, GateDecision
from agent_boundary_gate.doctor import read_regular_input
from agent_boundary_gate.findings import Finding
from agent_boundary_gate.rerun import RerunPlan, plan_rerun

INPUT_LIMIT = 4 * 1024 * 1024
DISPATCH_FILE = "rerun-dispatch.json"
PLAN_FILE = "rerun-plan.json"


def _write_new(path: Path, text: str) -> None:
    # Exclusive and no symlink follow: an existing file, even a dangling link, is an error.
    # The file is ours once it is created, so a failed write removes it; a failure to
    # create it removes nothing.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(text)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def plan_rerun_files(
    *,
    finding: Path,
    dispatch: Path,
    decision: Path,
    output: Path,
    applied_policy_digest: str,
    effective_policy_digest: str,
    run_id: str,
    attempt_id: str,
    dispatched_at: str,
    deadline: str,
    boundary_configuration_digest: str | None = None,
) -> RerunPlan:
    """Write `rerun-dispatch.json` and `rerun-plan.json` into `output`; return the plan.

    Bad input (a file that is not a regular file, a contract that does not validate, inputs
    that do not belong together, a time that is not ISO 8601 with an offset) raises
    `OSError`, `ValidationError` or `ValueError`; nothing is written in that case.
    """
    original_finding = Finding.model_validate_json(read_regular_input(finding, limit=INPUT_LIMIT))
    original_dispatch = Dispatch.model_validate_json(
        read_regular_input(dispatch, limit=INPUT_LIMIT)
    )
    original_decision = GateDecision.model_validate_json(
        read_regular_input(decision, limit=INPUT_LIMIT)
    )
    rerun, plan = plan_rerun(
        original_finding,
        original_dispatch,
        original_decision,
        applied_policy_digest=applied_policy_digest,
        effective_policy_digest=effective_policy_digest,
        run_id=run_id,
        attempt_id=attempt_id,
        dispatched_at=datetime.fromisoformat(dispatched_at),
        deadline=datetime.fromisoformat(deadline),
        boundary_configuration_digest=boundary_configuration_digest,
    )
    output.mkdir(parents=True, exist_ok=True)
    # Refuse a half-written pair: both names must be free before either is written.
    if any(
        (output / name).exists() or (output / name).is_symlink()
        for name in (DISPATCH_FILE, PLAN_FILE)
    ):
        raise ValueError("output-exists")
    written: list[Path] = []
    try:
        for name, text in (
            (DISPATCH_FILE, json.dumps(json.loads(rerun.model_dump_json()), indent=2) + "\n"),
            (PLAN_FILE, plan.model_dump_json(indent=2) + "\n"),
        ):
            _write_new(output / name, text)
            written.append(output / name)
    except BaseException:
        # Never leave one output without the other. Only files this call created are removed.
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return plan
