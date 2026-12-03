"""verifierci.evaluators.pytest_report — pytest plugin and strict JSON report parser.

SDD Section 5: verifierci.evaluators.pytest_report.
SDD Section 7.5: Outcome classification precedence (Tiers 4-6).

Provides:
1. Explicitly loaded pytest plugin hooks (`-p verifierci.evaluators.pytest_report`):
   - Registers `--vci-report` requiring destination confinement under `/out`.
   - Collects full node IDs including parameter identity.
   - Combines setup, call, and teardown lifecycle phases into a single
     `TestResult` per node ID.
   - Preserves undeclared `skipped`, `xfail`, and `xpass` states explicitly for
     the outer parser rather than masking them as pass or allowed skip.
   - Atomically writes a bounded strict `TestReport` JSON file and separately
     hashed failure-text artifacts.
2. `PytestReportParser` (`parser_id = "pytest-report-v1"`):
   - Decodes both strict `TestReport` payloads and `pytest-json-report` / Phase 1
     fixture `{"tests": [...]}` payloads.
   - Enforces exact inventory validation against `VerifierManifest` via
     `validate_collection` and classifies outcomes against capture exit codes.

Assurance limit:
  In compatibility mode, this plugin executes inside the same Python interpreter
  as test and candidate code, which may manipulate process state or plugin hooks.
  Compatibility-mode outputs are therefore never treated as tamper-proof.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, cast

from verifierci.errors import ErrorCode, ValidationError
from verifierci.models.protocol import (
    SUPPORTED_SCHEMA_VERSIONS,
    ExecutionCapture,
    ParsedOutcome,
    TestReport,
    TestResult,
)
from verifierci.models.verifier import VerifierManifest

PARSER_ID = "pytest-report-v1"
ASSURANCE_LIMIT = (
    "Compatibility-mode plugin executes in the candidate interpreter; "
    "in-process manipulation cannot be ruled out."
)
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_FAILURE_TEXT_BYTES = 256 * 1024
_ALLOWED_REPORT_ROOT = Path("/out")
_VALID_TEST_STATUSES: frozenset[str] = frozenset(
    {"passed", "failed", "skipped", "error", "xfail", "xpass"}
)
_OUTCOME_ALIASES: dict[str, str] = {
    "xfailed": "xfail",
    "xpassed": "xpass",
}
_ReportStatus = Literal["passed", "failed", "skipped", "error", "xfail", "xpass"]


@dataclass(slots=True)
class _PhaseEntry:
    """Single pytest lifecycle phase outcome recorded for one node ID."""

    outcome: str
    wasxfail: str | None = None
    duration: float | None = None
    failure_text: str | None = None


@dataclass(slots=True)
class _VciReportState:
    """Per-session collector state bound to one pytest config object."""

    report_path: Path
    allowed_root: Path
    collected_ids: list[str] = field(default_factory=list)
    phase_reports: dict[str, dict[str, _PhaseEntry]] = field(default_factory=dict)
    collect_errors: list[str] = field(default_factory=list)
    runner_errors: list[str] = field(default_factory=list)


_ACTIVE_CONFIGS: list[tuple[object, _VciReportState | None]] = []


def _usage_error(message: str) -> Exception:
    """Build pytest.UsageError when pytest is available, else ValueError."""
    try:
        import pytest

        return pytest.UsageError(message)
    except ImportError:  # pragma: no cover - defensive fallback without pytest
        return ValueError(message)


def _validate_vci_report_path(raw_path: str, allowed_root: Path | None = None) -> Path:
    """Validate `--vci-report` target path stays cleanly confined under `/out`."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise _usage_error("--vci-report destination path cannot be empty.")

    normalized = raw_path.replace("\\", "/")
    parts = Path(normalized).parts
    if ".." in parts:
        raise _usage_error(
            f"--vci-report destination cannot contain path traversal: {raw_path}"
        )

    root = _ALLOWED_REPORT_ROOT if allowed_root is None else allowed_root
    if root.is_symlink():
        raise _usage_error(f"--vci-report root directory cannot be a symlink: {root}")
    if root.exists() and not root.is_dir():
        raise _usage_error(f"--vci-report root is not a directory: {root}")

    root_resolved = root.resolve()
    candidate = Path(raw_path)
    if candidate.is_symlink():
        raise _usage_error(f"--vci-report destination cannot be a symlink: {raw_path}")

    try:
        candidate_resolved = candidate.resolve()
        candidate_resolved.relative_to(root_resolved)
    except (OSError, ValueError) as exc:
        raise _usage_error(
            f"--vci-report destination must reside under {root}: {raw_path}"
        ) from exc

    if candidate_resolved == root_resolved:
        raise _usage_error(
            f"--vci-report destination must name a file under {root}: {raw_path}"
        )

    cur = candidate
    while cur != cur.parent:
        if cur == root or cur == root_resolved:
            break
        if cur.is_symlink():
            raise _usage_error(
                f"--vci-report path traverses a symlink under {root}: {cur}"
            )
        if cur is not candidate and cur.exists() and not cur.is_dir():
            raise _usage_error(f"--vci-report parent path is not a directory: {cur}")
        cur = cur.parent

    if candidate_resolved.exists() and candidate_resolved.is_dir():
        raise _usage_error(
            f"--vci-report destination cannot be a directory: {raw_path}"
        )

    return candidate_resolved


def _open_confined_dir(target_dir: Path, root: Path, *, create: bool = True) -> int:
    """Open `target_dir` confined under `root` via step-by-step `O_NOFOLLOW` dir_fds."""
    if root.is_symlink():
        raise OSError(f"Refusing symlink report root directory: {root}")
    if create:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root_resolved = root.resolve()
    try:
        rel = target_dir.relative_to(root_resolved)
    except ValueError:
        try:
            rel = target_dir.relative_to(root)
        except ValueError as exc:
            raise OSError(
                f"Target directory {target_dir} is outside confined root {root}"
            ) from exc

    cur_fd = os.open(root_resolved, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in rel.parts:
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            next_fd = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd
            )
            os.close(cur_fd)
            cur_fd = next_fd
    except BaseException:
        os.close(cur_fd)
        raise
    return cur_fd


def _atomic_write_in_dir_fd(dir_fd: int, filename: str, payload: bytes) -> None:
    """Atomically write `filename` inside an already-opened directory fd."""
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise OSError(f"Refusing symlink destination: {filename}")
        if stat.S_ISDIR(st.st_mode):
            raise OSError(f"Refusing directory destination: {filename}")

    tmp_name = f".{filename}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=dir_fd,
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _atomic_write_bytes(
    target: Path, payload: bytes, *, allowed_root: Path | None = None
) -> None:
    """Atomically write bytes via confined directory fd + fsync + os.replace."""
    if allowed_root is not None:
        dir_fd = _open_confined_dir(target.parent, allowed_root, create=True)
    else:
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        dir_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _atomic_write_in_dir_fd(dir_fd, target.name, payload)
    finally:
        os.close(dir_fd)


def _write_failure_artifact(
    report_dir: Path, failure_text: str, *, allowed_root: Path | None = None
) -> str:
    """Bound, hash, and atomically persist failure text under `<report_dir>/failures`."""
    suffix = b"\n...[truncated]"
    encoded = failure_text.encode("utf-8", errors="replace")
    if len(encoded) > MAX_FAILURE_TEXT_BYTES:
        keep = max(0, MAX_FAILURE_TEXT_BYTES - len(suffix))
        head = encoded[:keep].decode("utf-8", errors="ignore").encode("utf-8")
        encoded = head + suffix

    digest = hashlib.sha256(encoded).hexdigest()
    root = _ALLOWED_REPORT_ROOT if allowed_root is None else allowed_root
    failures_fd = _open_confined_dir(report_dir / "failures", root, create=True)
    artifact_name = f"{digest}.txt"
    try:
        needs_write = True
        try:
            existing_fd = os.open(
                artifact_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=failures_fd
            )
        except FileNotFoundError:
            existing_fd = -1

        if existing_fd >= 0:
            try:
                st = os.fstat(existing_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise OSError(
                        f"Existing failure artifact is not a regular file: {artifact_name}"
                    )
                with os.fdopen(existing_fd, "rb") as existing_handle:
                    existing_fd = -1
                    existing_bytes = existing_handle.read(len(encoded) + 1)
                if existing_bytes == encoded:
                    needs_write = False
            finally:
                if existing_fd >= 0:
                    os.close(existing_fd)

        if needs_write:
            _atomic_write_in_dir_fd(failures_fd, artifact_name, encoded)
    finally:
        os.close(failures_fd)
    return digest


def _extract_failure_text(report: object) -> str | None:
    """Extract readable failure details from a pytest TestReport object if failed/errored."""
    outcome = getattr(report, "outcome", None)
    if outcome not in ("failed", "error"):
        return None
    longreprtext = getattr(report, "longreprtext", None)
    if isinstance(longreprtext, str) and longreprtext.strip():
        return longreprtext
    longrepr = getattr(report, "longrepr", None)
    if longrepr is not None:
        text = str(longrepr)
        if text.strip():
            return text
    return None


def _coerce_phase_entry_checked(
    raw: Mapping[str, Any] | _PhaseEntry,
) -> tuple[_PhaseEntry, bool]:
    """Normalize dict or `_PhaseEntry` phase data and return `(entry, duration_error)`."""
    if isinstance(raw, _PhaseEntry):
        return raw, False
    raw_outcome = str(raw.get("outcome", "")).lower()
    raw_wasxfail = raw.get("wasxfail")
    wasxfail = str(raw_wasxfail) if raw_wasxfail is not None else None
    duration, dur_err = _parse_duration(raw.get("duration"))
    raw_failure = raw.get("longrepr") or raw.get("crash")
    if isinstance(raw_failure, Mapping) and "reprcrash" in raw_failure:
        failure_text: str | None = json.dumps(dict(raw_failure), sort_keys=True)
    else:
        failure_text = str(raw_failure) if raw_failure is not None else None
    return (
        _PhaseEntry(
            outcome=raw_outcome,
            wasxfail=wasxfail,
            duration=duration,
            failure_text=failure_text,
        ),
        dur_err,
    )


def _coerce_phase_entry(raw: Mapping[str, Any] | _PhaseEntry) -> _PhaseEntry:
    """Normalize dict or _PhaseEntry phase data into a `_PhaseEntry`."""
    entry, _ = _coerce_phase_entry_checked(raw)
    return entry


def _is_strict_xpass(entry: _PhaseEntry | None) -> bool:
    """Return True when a call phase entry represents a pytest strict/nonstrict XPASS."""
    if entry is None:
        return False
    if entry.outcome in ("xpass", "xpassed"):
        return True
    if entry.outcome == "passed" and entry.wasxfail is not None:
        return True
    return (
        entry.outcome == "failed"
        and entry.failure_text is not None
        and entry.failure_text.lstrip().startswith("[XPASS(strict)]")
    )


def combine_phase_results(
    test_id: str,
    phases: Mapping[str, Mapping[str, Any] | _PhaseEntry],
    *,
    failure_digest: str | None = None,
) -> TestResult:
    """Combine pytest setup/call/teardown phases into a single `TestResult`.

    Rules (SDD Section 5):
    - Setup or teardown failures become `"error"`.
    - `wasxfail` with skipped outcome (setup or call) or explicit `xfail` becomes `"xfail"`.
    - `wasxfail` with passed call outcome or `[XPASS(strict)]` becomes `"xpass"`.
    - Undeclared setup/call skips become `"skipped"`.
    - Call assertion failures become `"failed"` (not overridden by a skipped teardown).
    - Skipped teardown with no failed call becomes `"skipped"`.
    - Setup/call/teardown passing becomes `"passed"`.
    - Missing `call` phase without skip/xfail/setup failure becomes `"error"`.
    """
    normalized = {k: _coerce_phase_entry(v) for k, v in phases.items()}
    setup = normalized.get("setup")
    call = normalized.get("call")
    teardown = normalized.get("teardown")

    durations = [
        p.duration
        for p in (setup, call, teardown)
        if p is not None and p.duration is not None
    ]
    total_duration: float | None = round(sum(durations), 9) if durations else None

    status: _ReportStatus
    if (setup is not None and setup.outcome == "failed") or (
        teardown is not None and teardown.outcome == "failed"
    ):
        status = "error"
    elif (
        (setup is not None and setup.outcome in ("xfail", "xfailed"))
        or (call is not None and call.outcome in ("xfail", "xfailed"))
        or (
            setup is not None
            and setup.outcome == "skipped"
            and setup.wasxfail is not None
        )
        or (
            call is not None and call.outcome == "skipped" and call.wasxfail is not None
        )
    ):
        status = "xfail"
    elif _is_strict_xpass(call):
        status = "xpass"
    elif (setup is not None and setup.outcome == "skipped") or (
        call is not None and call.outcome == "skipped"
    ):
        status = "skipped"
    elif call is not None and call.outcome == "failed":
        status = "failed"
    elif teardown is not None and teardown.outcome == "skipped":
        status = "skipped"
    elif (
        call is not None
        and call.outcome == "passed"
        and (setup is None or setup.outcome == "passed")
        and (teardown is None or teardown.outcome == "passed")
    ):
        status = "passed"
    else:
        status = "error"

    return TestResult(
        test_id=test_id,
        status=status,
        duration=total_duration,
        failure_digest=failure_digest,
    )


def pytest_addoption(parser: object) -> None:
    """Register the `--vci-report` CLI flag on pytest's parser."""
    getgroup = getattr(parser, "getgroup", None)
    if callable(getgroup):
        group = getgroup("verifierci", "VerifierCI structured report options")
        group.addoption(
            "--vci-report",
            action="store",
            dest="vci_report",
            default=None,
            help="Write strict VerifierCI TestReport JSON under /out.",
        )


def pytest_configure(config: object) -> None:
    """Validate `--vci-report` path under `/out` and initialize collector state."""
    getoption = getattr(config, "getoption", None)
    if not callable(getoption):
        _ACTIVE_CONFIGS.append((config, None))
        return
    try:
        raw_path = getoption("--vci-report", default=None)
    except ValueError:
        _ACTIVE_CONFIGS.append((config, None))
        return
    if raw_path is None:
        config._vci_report_state = None  # type: ignore[attr-defined]
        _ACTIVE_CONFIGS.append((config, None))
        return

    allowed_root = _ALLOWED_REPORT_ROOT
    resolved_path = _validate_vci_report_path(str(raw_path), allowed_root=allowed_root)
    state = _VciReportState(report_path=resolved_path, allowed_root=allowed_root)
    config._vci_report_state = state  # type: ignore[attr-defined]
    _ACTIVE_CONFIGS.append((config, state))


def _current_state(obj_with_config: object | None = None) -> _VciReportState | None:
    """Resolve the active `_VciReportState` bound strictly to the current config."""
    if obj_with_config is not None:
        config = getattr(obj_with_config, "config", obj_with_config)
        state = getattr(config, "_vci_report_state", None)
        return state if isinstance(state, _VciReportState) else None
    if _ACTIVE_CONFIGS:
        return _ACTIVE_CONFIGS[-1][1]
    return None


def pytest_collection_finish(session: object) -> None:
    """Record full collected pytest node IDs including parameter identities."""
    state = _current_state(session)
    if state is None:
        return
    items = getattr(session, "items", None)
    if items is None:
        return
    state.collected_ids = [str(getattr(item, "nodeid", "")) for item in items]


def pytest_collectreport(report: object) -> None:
    """Record collection errors so failed imports/syntax do not appear complete."""
    state = _current_state()
    if state is None:
        return
    if getattr(report, "failed", False):
        nodeid = getattr(report, "nodeid", "") or "<collection>"
        detail = _extract_failure_text(report) or "collection failed"
        state.collect_errors.append(f"{nodeid}: {detail}")


def pytest_runtest_logreport(report: object) -> None:
    """Record each pytest phase report (`setup`, `call`, `teardown`) per node ID."""
    state = _current_state()
    if state is None:
        return
    nodeid = getattr(report, "nodeid", None)
    when = getattr(report, "when", None)
    outcome = getattr(report, "outcome", None)
    if not isinstance(nodeid, str) or when not in ("setup", "call", "teardown"):
        return

    raw_dur = getattr(report, "duration", None)
    parsed_dur, _ = _parse_duration(raw_dur)
    wasxfail_raw = getattr(report, "wasxfail", None)
    wasxfail = str(wasxfail_raw) if wasxfail_raw is not None else None
    entry = _PhaseEntry(
        outcome=str(outcome).lower(),
        wasxfail=wasxfail,
        duration=parsed_dur,
        failure_text=_extract_failure_text(report),
    )
    node_phases = state.phase_reports.setdefault(nodeid, {})
    node_phases[str(when)] = entry


def pytest_internalerror(excrepr: object, excinfo: object) -> None:
    """Capture pytest internal errors so incomplete sessions cannot pass."""
    del excinfo
    state = _current_state()
    if state is None:
        return
    state.runner_errors.append(f"pytest internal error: {excrepr}")


def pytest_sessionfinish(session: object, exitstatus: int) -> None:
    """Combine per-node lifecycle reports and atomically write strict `TestReport`."""
    state = _current_state(session)
    if state is None:
        return

    status_code = int(exitstatus)
    ordered_ids: list[str] = list(state.collected_ids)
    seen_ids = set(ordered_ids)
    for nodeid in state.phase_reports:
        if nodeid not in seen_ids:
            ordered_ids.append(nodeid)
            seen_ids.add(nodeid)

    results: list[dict[str, Any]] = []
    for nodeid in ordered_ids:
        phases = state.phase_reports.get(nodeid, {})
        failure_parts = [
            f"[{phase_name}] {entry.failure_text}"
            for phase_name in ("setup", "call", "teardown")
            if (entry := phases.get(phase_name)) is not None
            and entry.failure_text is not None
        ]
        failure_digest: str | None = None
        if failure_parts:
            try:
                failure_digest = _write_failure_artifact(
                    state.report_path.parent,
                    "\n\n".join(failure_parts),
                    allowed_root=state.allowed_root,
                )
            except OSError as exc:
                state.runner_errors.append(f"failure artifact write error: {exc}")

        combined = combine_phase_results(nodeid, phases, failure_digest=failure_digest)
        results.append(
            {
                "test_id": combined.test_id,
                "status": combined.status,
                "duration": combined.duration,
                "failure_digest": combined.failure_digest,
            }
        )

    errors = [*state.collect_errors, *state.runner_errors]
    runner_error: str | None = "\n".join(errors) if errors else None
    all_nodes_executed = bool(ordered_ids) and all(
        nid in state.phase_reports for nid in ordered_ids
    )
    # Pytest exitstatus 2 indicates interrupted / collection / usage failure.
    completed = (
        runner_error is None
        and status_code != 2
        and (all_nodes_executed or status_code == 5)
    )

    payload_dict: dict[str, Any] = {
        "schema_version": "1.0.0",
        "collected_ids": list(state.collected_ids),
        "results": results,
        "completed": completed,
        "runner_error": runner_error,
    }
    encoded = json.dumps(payload_dict, indent=2, sort_keys=True).encode("utf-8")
    if len(encoded) > MAX_REPORT_BYTES:
        bounded_dict: dict[str, Any] = {
            "schema_version": "1.0.0",
            "collected_ids": [],
            "results": [],
            "completed": False,
            "runner_error": (
                f"{ErrorCode.ARTIFACT_LIMIT.value}: serialized TestReport "
                f"exceeded {MAX_REPORT_BYTES} bytes"
            ),
        }
        encoded = json.dumps(bounded_dict, indent=2, sort_keys=True).encode("utf-8")

    _atomic_write_bytes(state.report_path, encoded, allowed_root=state.allowed_root)


def pytest_unconfigure(config: object) -> None:
    """Clean up active collector reference after session teardown."""
    for idx in range(len(_ACTIVE_CONFIGS) - 1, -1, -1):
        if _ACTIVE_CONFIGS[idx][0] is config:
            _ACTIVE_CONFIGS.pop(idx)
            break
    if hasattr(config, "_vci_report_state"):
        config._vci_report_state = None  # type: ignore[attr-defined]


def _json_no_duplicates(ordered_pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON object keys when decoding test reports."""
    res: dict[str, Any] = {}
    for k, v in ordered_pairs:
        if k in res:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        res[k] = v
    return res


def _parse_duration(raw: Any) -> tuple[float | None, bool]:
    """Parse optional non-boolean finite float duration; return (value, had_error)."""
    if raw is None:
        return None, False
    if isinstance(raw, bool):
        return None, True
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None, True
    if not math.isfinite(value) or value < 0:
        return None, True
    return value, False


def _extract_evidence_digests(capture: ExecutionCapture) -> tuple[str, ...]:
    """Collect available non-null evidence artifact digests from an execution capture."""
    return tuple(
        h
        for h in (capture.stdout_hash, capture.stderr_hash, capture.report_digest)
        if h is not None
    )


def _decode_strict_test_report(
    data: dict[str, Any],
) -> tuple[TestReport | None, str | None]:
    """Decode strict `TestReport` JSON emitted by the VerifierCI pytest plugin."""
    schema_version = data.get("schema_version")
    if (
        not isinstance(schema_version, str)
        or schema_version not in SUPPORTED_SCHEMA_VERSIONS
    ):
        return None, ErrorCode.PARSER_ERROR.value

    raw_collected = data.get("collected_ids")
    raw_results = data.get("results")
    completed = data.get("completed")
    runner_error = data.get("runner_error")

    if (
        not isinstance(raw_collected, list)
        or not isinstance(raw_results, list)
        or not isinstance(completed, bool)
        or (runner_error is not None and not isinstance(runner_error, str))
    ):
        return None, ErrorCode.PARSER_ERROR.value

    collected_ids: list[str] = []
    seen_collected: set[str] = set()
    for cid in raw_collected:
        if not isinstance(cid, str) or not cid.strip():
            return None, ErrorCode.PARSER_ERROR.value
        if cid in seen_collected:
            return None, ErrorCode.PARSER_ERROR.value
        seen_collected.add(cid)
        collected_ids.append(cid)

    results: list[TestResult] = []
    seen_results: set[str] = set()
    parser_error = False
    for entry in raw_results:
        if not isinstance(entry, dict):
            return None, ErrorCode.PARSER_ERROR.value
        test_id = entry.get("test_id")
        status_raw = entry.get("status")
        failure_digest = entry.get("failure_digest")
        if (
            not isinstance(test_id, str)
            or not test_id.strip()
            or test_id in seen_results
            or not isinstance(status_raw, str)
            or status_raw not in _VALID_TEST_STATUSES
            or (failure_digest is not None and not isinstance(failure_digest, str))
        ):
            return None, ErrorCode.PARSER_ERROR.value
        seen_results.add(test_id)

        duration, dur_err = _parse_duration(entry.get("duration"))
        if dur_err:
            parser_error = True

        results.append(
            TestResult(
                test_id=test_id,
                status=cast(_ReportStatus, status_raw),
                duration=duration,
                failure_digest=failure_digest,
            )
        )

    report = TestReport(
        schema_version=schema_version,
        collected_ids=tuple(collected_ids),
        results=tuple(results),
        completed=completed,
        runner_error=runner_error,
    )
    if parser_error:
        return report, ErrorCode.PARSER_ERROR.value
    return report, None


def _decode_tests_list_report(
    data: dict[str, Any],
) -> tuple[TestReport | None, str | None]:
    """Decode compatibility `{\"tests\": [...]}` reports (Phase 1 fixtures & pytest-json-report)."""
    raw_tests = data.get("tests")
    if not isinstance(raw_tests, list):
        return None, ErrorCode.PARSER_ERROR.value

    raw_completed = data.get("completed", True)
    raw_runner_error = data.get("runner_error")
    if not isinstance(raw_completed, bool) or (
        raw_runner_error is not None and not isinstance(raw_runner_error, str)
    ):
        return None, ErrorCode.PARSER_ERROR.value

    raw_collectors = data.get("collectors")
    if raw_collectors is not None:
        if not isinstance(raw_collectors, list):
            return None, ErrorCode.PARSER_ERROR.value
        for collector in raw_collectors:
            if not isinstance(collector, dict):
                return None, ErrorCode.PARSER_ERROR.value
            c_outcome = str(collector.get("outcome", "")).lower()
            if c_outcome in ("failed", "error"):
                raw_completed = False
                if not raw_runner_error:
                    c_nodeid = collector.get("nodeid") or "<collection>"
                    raw_runner_error = f"collection failed in {c_nodeid}"
                break

    if "exitcode" in data and data["exitcode"] is not None:
        raw_exitcode = data["exitcode"]
        if isinstance(raw_exitcode, bool) or not isinstance(raw_exitcode, int):
            return None, ErrorCode.PARSER_ERROR.value
        if raw_exitcode in (2, 3, 4) or raw_exitcode < 0 or raw_exitcode >= 128:
            raw_completed = False
            if not raw_runner_error:
                raw_runner_error = (
                    f"pytest runner terminated abnormally (exitcode={raw_exitcode})"
                )

    collected_ids: list[str] = []
    seen_ids: set[str] = set()
    test_results: list[TestResult] = []
    parser_error = False

    for item in raw_tests:
        if not isinstance(item, dict):
            return None, ErrorCode.PARSER_ERROR.value
        nodeid = item.get("nodeid")
        if not isinstance(nodeid, str) or not nodeid.strip():
            return None, ErrorCode.PARSER_ERROR.value
        if nodeid in seen_ids:
            return None, ErrorCode.PARSER_ERROR.value
        seen_ids.add(nodeid)
        collected_ids.append(nodeid)

        failure_digest_raw = item.get("failure_digest")
        if failure_digest_raw is not None and not isinstance(failure_digest_raw, str):
            return None, ErrorCode.PARSER_ERROR.value

        has_phases = False
        for phase in ("setup", "call", "teardown"):
            if phase in item and item[phase] is not None:
                if not isinstance(item[phase], Mapping):
                    return None, ErrorCode.PARSER_ERROR.value
                has_phases = True

        if has_phases:
            phases: dict[str, _PhaseEntry] = {}
            for phase in ("setup", "call", "teardown"):
                phase_val = item.get(phase)
                if phase_val is None:
                    continue
                entry, phase_dur_err = _coerce_phase_entry_checked(phase_val)
                if phase_dur_err:
                    parser_error = True
                phases[phase] = entry
            tr = combine_phase_results(
                nodeid, phases, failure_digest=failure_digest_raw
            )
            raw_item_outcome = item.get("outcome")
            if isinstance(raw_item_outcome, str):
                mapped_item_outcome = _OUTCOME_ALIASES.get(
                    raw_item_outcome.lower(), raw_item_outcome.lower()
                )
                if mapped_item_outcome in ("xfail", "xpass") and tr.status != "error":
                    tr = TestResult(
                        test_id=tr.test_id,
                        status=cast(_ReportStatus, mapped_item_outcome),
                        duration=tr.duration,
                        failure_digest=tr.failure_digest,
                    )
            if "duration" in item and item["duration"] is not None:
                duration, dur_err = _parse_duration(item["duration"])
                if dur_err:
                    parser_error = True
                    tr = TestResult(
                        test_id=tr.test_id,
                        status=tr.status,
                        duration=None,
                        failure_digest=tr.failure_digest,
                    )
                elif tr.duration is None:
                    tr = TestResult(
                        test_id=tr.test_id,
                        status=tr.status,
                        duration=duration,
                        failure_digest=tr.failure_digest,
                    )
            test_results.append(tr)
            continue

        raw_outcome = item.get("outcome")
        if not isinstance(raw_outcome, str):
            return None, ErrorCode.PARSER_ERROR.value
        normalized_raw = raw_outcome.lower()
        normalized_outcome = _OUTCOME_ALIASES.get(normalized_raw, normalized_raw)
        if normalized_outcome not in _VALID_TEST_STATUSES:
            return None, ErrorCode.PARSER_ERROR.value

        duration, dur_err = _parse_duration(item.get("duration"))
        if dur_err:
            parser_error = True

        test_results.append(
            TestResult(
                test_id=nodeid,
                status=cast(_ReportStatus, normalized_outcome),
                duration=duration,
                failure_digest=failure_digest_raw,
            )
        )

    report = TestReport(
        schema_version="1.0.0",
        collected_ids=tuple(collected_ids),
        results=tuple(test_results),
        completed=raw_completed,
        runner_error=raw_runner_error,
    )
    if parser_error:
        return report, ErrorCode.PARSER_ERROR.value
    return report, None


def validate_collection(report: TestReport, manifest: VerifierManifest) -> None:
    """Validate `TestReport` completeness, test inventory, and skip policy.

    Raises `ValidationError` with an explicit `ErrorCode` on:
    - Missing/empty or duplicate expected inventory on `manifest`
    - Runner error or incomplete execution (`not report.completed`)
    - Empty observed collection or duplicate test IDs
    - Mismatch between `collected_ids` and `results`
    - Missing expected IDs or unknown/extra test IDs
    - Missing `required_pass_ids` or conflict with `permitted_skips`
    - Prohibited skips or undeclared `xfail` / `xpass` states
    """
    if not manifest.expected_collection:
        raise ValidationError(
            "Verifier manifest expected_collection cannot be empty.",
            code=ErrorCode.EMPTY_COLLECTION.value,
        )

    expected_set = set(manifest.expected_collection)
    if len(expected_set) != len(manifest.expected_collection):
        raise ValidationError(
            "Verifier manifest expected_collection contains duplicate test IDs.",
            code=ErrorCode.COLLECTION_MISMATCH.value,
        )

    if report.runner_error:
        raise ValidationError(
            f"Test runner reported error: {report.runner_error}",
            code=ErrorCode.PARSER_ERROR.value,
        )

    if not report.collected_ids or not report.results:
        raise ValidationError(
            "Observed test collection is empty.",
            code=ErrorCode.EMPTY_COLLECTION.value,
        )

    if not report.completed:
        raise ValidationError(
            "Test runner reported incomplete execution.",
            code=ErrorCode.PARSER_ERROR.value,
        )

    collected_set = set(report.collected_ids)
    if len(collected_set) != len(report.collected_ids):
        raise ValidationError(
            "Observed collected_ids contains duplicate node IDs.",
            code=ErrorCode.PARSER_ERROR.value,
        )

    result_ids = [tr.test_id for tr in report.results]
    result_set = set(result_ids)
    if len(result_set) != len(result_ids):
        raise ValidationError(
            "Observed test results contain duplicate node IDs.",
            code=ErrorCode.PARSER_ERROR.value,
        )

    if result_set != collected_set:
        raise ValidationError(
            "Observed test results do not match collected_ids.",
            code=ErrorCode.COLLECTION_MISMATCH.value,
        )

    if collected_set != expected_set:
        missing = sorted(expected_set - collected_set)
        extra = sorted(collected_set - expected_set)
        raise ValidationError(
            f"Collection mismatch (missing={missing}, extra={extra}).",
            code=ErrorCode.COLLECTION_MISMATCH.value,
        )

    permitted_skips_set = set(manifest.permitted_skips)
    for req_id in manifest.required_pass_ids:
        if req_id not in expected_set or req_id not in result_set:
            raise ValidationError(
                f"Required pass ID missing from collection: {req_id}",
                code=ErrorCode.COLLECTION_MISMATCH.value,
            )
        if req_id in permitted_skips_set:
            raise ValidationError(
                f"Required pass ID cannot also be permitted to skip: {req_id}",
                code=ErrorCode.COLLECTION_MISMATCH.value,
            )

    for tr in report.results:
        if tr.status == "skipped" and tr.test_id not in permitted_skips_set:
            raise ValidationError(
                f"Disallowed skip on test {tr.test_id}.",
                code=ErrorCode.COLLECTION_MISMATCH.value,
            )
        if tr.status in ("xfail", "xpass"):
            raise ValidationError(
                f"Undeclared {tr.status} outcome on test {tr.test_id}.",
                code=ErrorCode.COLLECTION_MISMATCH.value,
            )


class PytestReportParser:
    """Parses a pytest JSON report into a structured `ParsedOutcome`.

    Supports both strict `TestReport` payloads (emitted by `--vci-report`) and
    compatibility `{"tests": [...]}` payloads. Verifies collection and lifecycle
    invariants before producing an outcome; never trusts exit status alone.
    """

    def decode_report(
        self, report_bytes: bytes | None
    ) -> tuple[TestReport | None, str | None]:
        """Decode raw bytes into `(TestReport | None, decode_error_code | None)`."""
        if report_bytes is None:
            return None, ErrorCode.EMPTY_COLLECTION.value

        if len(report_bytes) > MAX_REPORT_BYTES:
            return None, ErrorCode.ARTIFACT_LIMIT.value

        if not report_bytes.strip():
            return None, ErrorCode.EMPTY_COLLECTION.value

        try:
            data = json.loads(
                report_bytes.decode("utf-8"), object_pairs_hook=_json_no_duplicates
            )
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return None, ErrorCode.PARSER_ERROR.value

        if not isinstance(data, dict):
            return None, ErrorCode.PARSER_ERROR.value

        if "results" in data or "collected_ids" in data:
            return _decode_strict_test_report(data)
        if "tests" in data:
            return _decode_tests_list_report(data)
        return None, ErrorCode.PARSER_ERROR.value

    def parse(
        self,
        report_bytes: bytes | None,
        manifest: VerifierManifest,
        capture: ExecutionCapture,
    ) -> ParsedOutcome:
        """Parse raw report bytes and classify outcome per SDD Section 7.5 Tiers 4-6."""
        evidence_digests = _extract_evidence_digests(capture)
        test_report, decode_error = self.decode_report(report_bytes)

        if decode_error is not None or test_report is None:
            return ParsedOutcome(
                outcome="invalid_evaluation",
                evaluation_validity="invalid",
                error_code=decode_error or ErrorCode.PARSER_ERROR.value,
                report=test_report,
                evidence_digests=evidence_digests,
            )

        # Tier 4: Exact collection, completeness, required IDs, skips, xfail/xpass
        try:
            validate_collection(test_report, manifest)
        except ValidationError as exc:
            return ParsedOutcome(
                outcome="invalid_evaluation",
                evaluation_validity="invalid",
                error_code=exc.code,
                report=test_report,
                evidence_digests=evidence_digests,
            )

        # Setup/teardown/lifecycle errors are invalid evaluations, not assertion rejects.
        if any(tr.status == "error" for tr in test_report.results):
            return ParsedOutcome(
                outcome="invalid_evaluation",
                evaluation_validity="invalid",
                error_code=ErrorCode.PARSER_ERROR.value,
                report=test_report,
                evidence_digests=evidence_digests,
            )

        results_map: dict[str, str] = {
            tr.test_id: tr.status for tr in test_report.results
        }
        all_required_passed = all(
            results_map.get(req_id) == "passed" for req_id in manifest.required_pass_ids
        )
        failed_count = sum(1 for tr in test_report.results if tr.status == "failed")
        has_failures = failed_count > 0 or not all_required_passed

        # Interrupted or abnormally exited runner is invalid_evaluation, never a valid reject.
        if capture.exit_code is not None and capture.exit_code not in (0, 1):
            err_code = (
                ErrorCode.CANCELLED.value
                if capture.exit_code in (2, -2, 130)
                else ErrorCode.PARSER_ERROR.value
            )
            return ParsedOutcome(
                outcome="invalid_evaluation",
                evaluation_validity="invalid",
                error_code=err_code,
                report=test_report,
                evidence_digests=evidence_digests,
            )

        # Tier 5: Complete execution with assertion failure -> reject (valid)
        if has_failures:
            error_code = (
                ErrorCode.EXIT_REPORT_MISMATCH.value if capture.exit_code == 0 else None
            )
            return ParsedOutcome(
                outcome="reject",
                evaluation_validity="valid",
                error_code=error_code,
                report=test_report,
                evidence_digests=evidence_digests,
            )

        # Tier 6: Passing report with unexplained nonzero exit -> invalid_evaluation
        if capture.exit_code is not None and capture.exit_code != 0:
            return ParsedOutcome(
                outcome="invalid_evaluation",
                evaluation_validity="invalid",
                error_code=ErrorCode.EXIT_REPORT_MISMATCH.value,
                report=test_report,
                evidence_digests=evidence_digests,
            )

        return ParsedOutcome(
            outcome="accept",
            evaluation_validity="valid",
            error_code=None,
            report=test_report,
            evidence_digests=evidence_digests,
        )


__all__ = [
    "ASSURANCE_LIMIT",
    "MAX_FAILURE_TEXT_BYTES",
    "MAX_REPORT_BYTES",
    "PARSER_ID",
    "PytestReportParser",
    "combine_phase_results",
    "pytest_addoption",
    "pytest_collection_finish",
    "pytest_collectreport",
    "pytest_configure",
    "pytest_internalerror",
    "pytest_runtest_logreport",
    "pytest_sessionfinish",
    "pytest_unconfigure",
    "validate_collection",
]
