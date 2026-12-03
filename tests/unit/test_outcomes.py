"""Unit tests for outcome classification and precedence.

SDD Section 7.5: Classification Precedence.
Tests strict ordering of infrastructure errors, build failures, timeouts/cancellations,
limit truncations, report parser evaluation, and evidence digest propagation.
"""

from __future__ import annotations

import json

import pytest

from verifierci.errors import ErrorCode
from verifierci.execution.outcomes import parse_capture
from verifierci.models.protocol import ExecutionCapture, ResourceUsage
from verifierci.models.verifier import VerifierManifest


def _make_capture(
    *,
    exit_code: int | None = 0,
    timed_out: bool = False,
    oom_killed: bool = False,
    cancelled: bool = False,
    build_exit_code: int | None = None,
    stdout_hash: str | None = "out_hash_1",
    stderr_hash: str | None = "err_hash_1",
    report_digest: str | None = "rep_hash_1",
    truncated: bool = False,
    runtime_error: str | None = None,
) -> ExecutionCapture:
    return ExecutionCapture(
        attempt_id="att-1",
        exit_code=exit_code,
        timed_out=timed_out,
        oom_killed=oom_killed,
        cancelled=cancelled,
        build_exit_code=build_exit_code,
        stdout_hash=stdout_hash,
        stderr_hash=stderr_hash,
        report_digest=report_digest,
        truncated=truncated,
        resources=ResourceUsage(
            duration=1.0,
            allocated_cpu=1.0,
            cpu_seconds=1.0,
            peak_memory=None,
            model_usage=None,
            estimated_cost=None,
            pricing_version=None,
            bytes_written=10,
        ),
        runtime_error=runtime_error,
    )


def _make_manifest(
    parser_id: str = "pytest-report-v1",
    *,
    expected_collection: tuple[str, ...] = ("tests/test.py::test_pass",),
    required_pass_ids: tuple[str, ...] = ("tests/test.py::test_pass",),
    permitted_skips: tuple[str, ...] = (),
) -> VerifierManifest:
    return VerifierManifest(
        manifest_hash="mhash" + "0" * 59,
        mode="compatibility",
        command=("pytest",),
        build_command=(),
        expected_collection=expected_collection,
        parser_id=parser_id,
        report_path="report.json",
        payload_digest="pay" + "0" * 61,
        allowed_edit_paths=("*",),
        required_pass_ids=required_pass_ids,
        permitted_skips=permitted_skips,
        timeout_seconds=30,
    )


def test_precedence_1_infrastructure_error() -> None:
    manifest = _make_manifest()
    # Even if cancelled or timed_out is also true, runtime_error takes precedence
    cap = _make_capture(runtime_error="Docker daemon died", timed_out=True)
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "error"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == "Docker daemon died"
    assert outcome.evidence_digests == ("out_hash_1", "err_hash_1", "rep_hash_1")


def test_precedence_1b_patch_error() -> None:
    manifest = _make_manifest()
    cap = _make_capture(runtime_error=ErrorCode.PATCH_ERROR.value)
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.PATCH_ERROR.value


def test_precedence_2_build_error() -> None:
    manifest = _make_manifest()
    cap = _make_capture(build_exit_code=2, timed_out=True)
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.BUILD_ERROR.value


def test_precedence_3_cancellation() -> None:
    manifest = _make_manifest()
    cap = _make_capture(cancelled=True, timed_out=True)
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.CANCELLED.value


def test_precedence_3_timeout() -> None:
    manifest = _make_manifest()
    cap = _make_capture(timed_out=True)
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.error_code == ErrorCode.TIMEOUT.value


def test_precedence_3_oom() -> None:
    manifest = _make_manifest()
    cap = _make_capture(oom_killed=True)
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.error_code == ErrorCode.RESOURCE_EXHAUSTED.value


def test_precedence_3_truncated() -> None:
    manifest = _make_manifest()
    cap = _make_capture(truncated=True)
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.error_code == ErrorCode.ARTIFACT_LIMIT.value


def test_precedence_4_report_parser_accept() -> None:
    manifest = _make_manifest()
    cap = _make_capture(exit_code=0)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "passed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "accept"
    assert outcome.evaluation_validity == "valid"
    assert outcome.error_code is None
    assert "rep_hash_1" in outcome.evidence_digests


def test_unknown_parser() -> None:
    manifest = _make_manifest(parser_id="unknown-parser-v9")
    cap = _make_capture(exit_code=0)
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.PARSER_ERROR.value


def test_precedence_tier_4_duplicate_ids() -> None:
    manifest = _make_manifest()
    cap = _make_capture(exit_code=0)
    report_data = {
        "tests": [
            {"nodeid": "tests/test.py::test_pass", "outcome": "passed"},
            {"nodeid": "tests/test.py::test_pass", "outcome": "passed"},
        ]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.PARSER_ERROR.value


def test_precedence_tier_4_missing_report() -> None:
    manifest = _make_manifest()
    cap = _make_capture(exit_code=0)
    outcome = parse_capture(cap, manifest, None)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.EMPTY_COLLECTION.value


def test_precedence_tier_4_collection_mismatch() -> None:
    manifest = _make_manifest(expected_collection=("tests/test.py::test_pass",))
    cap = _make_capture(exit_code=0)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::unexpected", "outcome": "passed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.COLLECTION_MISMATCH.value


def test_precedence_tier_4_forbidden_skip() -> None:
    manifest = _make_manifest(
        expected_collection=("tests/test.py::test_pass",),
        permitted_skips=(),
    )
    cap = _make_capture(exit_code=0)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "skipped"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.COLLECTION_MISMATCH.value


def test_precedence_tier_5_reject_valid_with_exit_0_mismatch() -> None:
    manifest = _make_manifest()
    # Test failed in report, but runner returned 0 -> reject (valid) with EXIT_REPORT_MISMATCH
    cap = _make_capture(exit_code=0)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "failed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "reject"
    assert outcome.evaluation_validity == "valid"
    assert outcome.error_code == "EXIT_REPORT_MISMATCH"
    assert outcome.report is not None


def test_precedence_tier_5_reject_valid_with_exit_1() -> None:
    manifest = _make_manifest()
    # Test failed in report and runner returned 1 -> reject (valid) with error_code=None
    cap = _make_capture(exit_code=1)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "failed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "reject"
    assert outcome.evaluation_validity == "valid"
    assert outcome.error_code is None
    assert outcome.report is not None


def test_precedence_tier_6_accept_valid_with_exit_0() -> None:
    manifest = _make_manifest()
    cap = _make_capture(exit_code=0)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "passed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "accept"
    assert outcome.evaluation_validity == "valid"
    assert outcome.error_code is None
    assert outcome.report is not None


def test_precedence_tier_6_accept_invalid_with_exit_mismatch() -> None:
    manifest = _make_manifest()
    # All tests passed in report, but exit_code was 1 -> invalid_evaluation with EXIT_REPORT_MISMATCH
    cap = _make_capture(exit_code=1)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "passed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == "EXIT_REPORT_MISMATCH"


def test_precedence_ordering_patch_and_build_over_timeout() -> None:
    manifest = _make_manifest()
    # Patch error beats timeout
    cap_patch = _make_capture(runtime_error=ErrorCode.PATCH_ERROR.value, timed_out=True)
    outcome_patch = parse_capture(cap_patch, manifest)
    assert outcome_patch.error_code == ErrorCode.PATCH_ERROR.value

    # Build error beats timeout
    cap_build = _make_capture(build_exit_code=1, timed_out=True)
    outcome_build = parse_capture(cap_build, manifest)
    assert outcome_build.error_code == ErrorCode.BUILD_ERROR.value


def test_precedence_ordering_timeout_over_report() -> None:
    manifest = _make_manifest()
    # Timeout beats valid passing report
    cap = _make_capture(exit_code=0, timed_out=True)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "passed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.error_code == ErrorCode.TIMEOUT.value
    assert outcome.report is None


def test_evidence_digests_propagation() -> None:
    manifest = _make_manifest()
    cap = _make_capture(
        stdout_hash="h_out",
        stderr_hash="h_err",
        report_digest="h_rep",
    )
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "passed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.evidence_digests == ("h_out", "h_err", "h_rep")


def test_patch_application_error_is_classified_as_patch_error_not_reject() -> None:
    """SDD Section 9.1: Patch application failure is classified as PATCH_ERROR, not reject."""
    manifest = _make_manifest()
    cap = _make_capture(
        exit_code=1,
        runtime_error=ErrorCode.PATCH_ERROR.value,
    )
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.PATCH_ERROR.value
    assert outcome.outcome != "reject"


def test_report_failure_overrides_zero_wrapper_exit() -> None:
    """SDD Section 9.1: Report failure overrides zero wrapper exit."""
    manifest = _make_manifest()
    # Test failed in report, but wrapper returned 0 -> reject with EXIT_REPORT_MISMATCH
    cap = _make_capture(exit_code=0)
    report_data = {
        "tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "failed"}]
    }
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "reject"
    assert outcome.evaluation_validity == "valid"
    assert outcome.error_code == "EXIT_REPORT_MISMATCH"
    assert outcome.report is not None


def test_empty_collection_is_invalid_evaluation() -> None:
    """Empty test collection produces invalid_evaluation with EMPTY_COLLECTION error code."""
    manifest = _make_manifest()
    cap = _make_capture(exit_code=0)
    report_data: dict[str, list[dict[str, str]]] = {"tests": []}
    outcome = parse_capture(cap, manifest, json.dumps(report_data).encode("utf-8"))
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.EMPTY_COLLECTION.value


def test_build_error_precedence_over_runtime_timeout() -> None:
    """Tier 2 BUILD_ERROR takes precedence over Tier 3 TIMEOUT."""
    manifest = _make_manifest()
    cap = _make_capture(
        runtime_error=ErrorCode.TIMEOUT.value,
        build_exit_code=1,
        timed_out=True,
    )
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.BUILD_ERROR.value


def test_infrastructure_error_precedence_over_build_error() -> None:
    """Tier 1 true infrastructure error takes precedence over Tier 2 BUILD_ERROR."""
    manifest = _make_manifest()
    cap = _make_capture(
        runtime_error=ErrorCode.INFRASTRUCTURE_ERROR.value,
        build_exit_code=1,
    )
    outcome = parse_capture(cap, manifest)
    assert outcome.outcome == "error"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.INFRASTRUCTURE_ERROR.value


@pytest.mark.parametrize(
    "runtime_error",
    [
        ErrorCode.BUILD_ERROR,
        ErrorCode.CANCELLED,
        ErrorCode.TIMEOUT,
        ErrorCode.RESOURCE_EXHAUSTED,
        ErrorCode.ARTIFACT_LIMIT,
    ],
)
def test_runtime_diagnostics_preserve_typed_invalid_outcome(
    runtime_error: ErrorCode,
) -> None:
    capture = _make_capture(runtime_error=runtime_error.value, stderr_hash=None)
    report = {"tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "passed"}]}

    result = parse_capture(capture, _make_manifest(), json.dumps(report).encode())

    assert result.outcome == "invalid_evaluation"
    assert result.evaluation_validity == "invalid"
    assert result.error_code == runtime_error.value
    assert result.report is None
    assert result.evidence_digests == ("out_hash_1", "rep_hash_1")


def test_digest_mismatch_propagates_as_error_not_verdict() -> None:
    capture = _make_capture(
        runtime_error=f"{ErrorCode.DIGEST_MISMATCH.value}: snapshot patch mismatch",
        stderr_hash=None,
    )
    report = {"tests": [{"nodeid": "tests/test.py::test_pass", "outcome": "passed"}]}
    result = parse_capture(capture, _make_manifest(), json.dumps(report).encode())

    assert result.outcome == "error"
    assert result.evaluation_validity == "invalid"
    assert result.error_code == ErrorCode.DIGEST_MISMATCH.value
    assert result.report is None


def test_verify_collection_direct_protocol_checks() -> None:
    from verifierci.errors import ValidationError
    from verifierci.execution.outcomes import verify_collection
    from verifierci.models.protocol import TestReport, TestResult

    manifest = _make_manifest(
        expected_collection=("t1", "t2"),
        required_pass_ids=("t1",),
        permitted_skips=("t2",),
    )

    valid_report = TestReport(
        schema_version="1.0.0",
        collected_ids=("t1", "t2"),
        results=(
            TestResult(
                test_id="t1", status="passed", duration=0.1, failure_digest=None
            ),
            TestResult(
                test_id="t2", status="skipped", duration=0.0, failure_digest=None
            ),
        ),
        completed=True,
        runner_error=None,
    )
    verify_collection(valid_report, manifest)

    # Empty manifest expected_collection
    with pytest.raises(ValidationError) as exc_empty_exp:
        verify_collection(
            valid_report,
            _make_manifest(expected_collection=(), required_pass_ids=()),
        )
    assert exc_empty_exp.value.code == ErrorCode.EMPTY_COLLECTION.value

    # Runner error and incomplete report
    with pytest.raises(ValidationError) as exc_runner:
        verify_collection(
            TestReport(
                schema_version="1.0.0",
                collected_ids=("t1", "t2"),
                results=valid_report.results,
                completed=False,
                runner_error="collection crash",
            ),
            manifest,
        )
    assert exc_runner.value.code == ErrorCode.PARSER_ERROR.value

    with pytest.raises(ValidationError) as exc_incomplete:
        verify_collection(
            TestReport(
                schema_version="1.0.0",
                collected_ids=("t1", "t2"),
                results=valid_report.results,
                completed=False,
                runner_error=None,
            ),
            manifest,
        )
    assert exc_incomplete.value.code == ErrorCode.PARSER_ERROR.value

    # Unknown extra test ID -> COLLECTION_MISMATCH
    with pytest.raises(ValidationError) as exc_extra:
        verify_collection(
            TestReport(
                schema_version="1.0.0",
                collected_ids=("t1", "t2", "t3"),
                results=(
                    *valid_report.results,
                    TestResult("t3", "passed", 0.1, None),
                ),
                completed=True,
                runner_error=None,
            ),
            manifest,
        )
    assert exc_extra.value.code == ErrorCode.COLLECTION_MISMATCH.value

    # Missing required_pass_ids -> COLLECTION_MISMATCH
    with pytest.raises(ValidationError) as exc_req:
        verify_collection(
            valid_report,
            _make_manifest(
                expected_collection=("t1", "t2"),
                required_pass_ids=("t1", "t_missing"),
            ),
        )
    assert exc_req.value.code == ErrorCode.COLLECTION_MISMATCH.value

    # Undeclared xfail / xpass -> COLLECTION_MISMATCH
    for status in ("xfail", "xpass"):
        with pytest.raises(ValidationError) as exc_special:
            verify_collection(
                TestReport(
                    schema_version="1.0.0",
                    collected_ids=("t1", "t2"),
                    results=(
                        TestResult("t1", "passed", 0.1, None),
                        TestResult("t2", status, 0.1, None),  # type: ignore[arg-type]
                    ),
                    completed=True,
                    runner_error=None,
                ),
                _make_manifest(
                    expected_collection=("t1", "t2"), required_pass_ids=("t1",)
                ),
            )
        assert exc_special.value.code == ErrorCode.COLLECTION_MISMATCH.value


def test_tier2_path_traversal_and_parser_exception_precedence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from verifierci.evaluators.pytest_report import PytestReportParser

    manifest = _make_manifest()

    # Tier 2 PATH_TRAVERSAL_ERROR beats Tier 3 timeout
    cap_trav = _make_capture(
        runtime_error=ErrorCode.PATH_TRAVERSAL_ERROR.value,
        timed_out=True,
    )
    out_trav = parse_capture(cap_trav, manifest)
    assert out_trav.outcome == "invalid_evaluation"
    assert out_trav.evaluation_validity == "invalid"
    assert out_trav.error_code == ErrorCode.PATH_TRAVERSAL_ERROR.value

    # Unexpected internal parser exception becomes error/PARSER_ERROR (SDD 7.5)
    def _boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("internal parser crash")

    monkeypatch.setattr(PytestReportParser, "parse", _boom)
    cap_ok = _make_capture(exit_code=0)
    out_exc = parse_capture(cap_ok, manifest, b"{}")
    assert out_exc.outcome == "error"
    assert out_exc.evaluation_validity == "invalid"
    assert out_exc.error_code == ErrorCode.PARSER_ERROR.value
    assert out_exc.evidence_digests == ("out_hash_1", "err_hash_1", "rep_hash_1")


def test_execution_outcome_dataclass_and_strict_setup_error() -> None:
    from verifierci.execution.outcomes import ExecutionOutcome

    ex = ExecutionOutcome(task_id="task-1", exit_code=0, output="ok")
    assert ex.task_id == "task-1"
    assert ex.exit_code == 0

    manifest = _make_manifest(
        expected_collection=("tests/test.py::test_pass",),
        required_pass_ids=("tests/test.py::test_pass",),
    )
    strict_err_report = {
        "schema_version": "1.0.0",
        "collected_ids": ["tests/test.py::test_pass"],
        "results": [
            {
                "test_id": "tests/test.py::test_pass",
                "status": "error",
                "duration": 0.02,
                "failure_digest": "f" * 64,
            }
        ],
        "completed": True,
        "runner_error": None,
    }
    cap = _make_capture(exit_code=1)
    out = parse_capture(cap, manifest, json.dumps(strict_err_report).encode("utf-8"))
    assert out.outcome == "invalid_evaluation"
    assert out.evaluation_validity == "invalid"
    assert out.error_code == ErrorCode.PARSER_ERROR.value
    assert out.report is not None
    assert out.report.results[0].status == "error"
    assert out.report.results[0].failure_digest == "f" * 64
