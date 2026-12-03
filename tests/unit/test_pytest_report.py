"""Unit tests for pytest JSON report parser.

SDD Section 7.5.
Tests compatibility-mode report evaluator:
- Runner crash / empty report
- Collection verification against expected collection
- Required passes and permitted skips
- Contradictory exit status handling
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from verifierci.errors import ErrorCode
from verifierci.evaluators.pytest_report import PytestReportParser
from verifierci.models.protocol import ExecutionCapture, ResourceUsage
from verifierci.models.verifier import VerifierManifest


def _make_capture(exit_code: int = 0) -> ExecutionCapture:
    return ExecutionCapture(
        attempt_id="att-1",
        exit_code=exit_code,
        timed_out=False,
        oom_killed=False,
        cancelled=False,
        build_exit_code=None,
        stdout_hash=None,
        stderr_hash=None,
        report_digest=None,
        truncated=False,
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
        runtime_error=None,
    )


def _make_manifest(
    expected_collection: tuple[str, ...] = ("tests/test_app.py::test_one",),
    required_pass_ids: tuple[str, ...] = ("tests/test_app.py::test_one",),
    permitted_skips: tuple[str, ...] = (),
) -> VerifierManifest:
    return VerifierManifest(
        manifest_hash="mhash" + "0" * 59,
        mode="compatibility",
        command=("pytest",),
        build_command=(),
        expected_collection=expected_collection,
        parser_id="pytest-report-v1",
        report_path="report.json",
        payload_digest="pay" + "0" * 61,
        allowed_edit_paths=("*",),
        required_pass_ids=required_pass_ids,
        permitted_skips=permitted_skips,
        timeout_seconds=30,
    )


def test_empty_report() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest()
    capture = _make_capture()

    outcome = parser.parse(None, manifest, capture)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.EMPTY_COLLECTION.value

    outcome2 = parser.parse(b"", manifest, capture)
    assert outcome2.error_code == ErrorCode.EMPTY_COLLECTION.value


def test_malformed_json() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest()
    capture = _make_capture()

    outcome = parser.parse(b"not json", manifest, capture)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.error_code == ErrorCode.PARSER_ERROR.value

    # JSON valid but not a dict
    outcome2 = parser.parse(b'"just a string"', manifest, capture)
    assert outcome2.outcome == "invalid_evaluation"
    assert outcome2.error_code == ErrorCode.PARSER_ERROR.value


def test_empty_test_collection() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest()
    capture = _make_capture()

    data: dict[str, Any] = {"tests": []}
    outcome = parser.parse(json.dumps(data).encode("utf-8"), manifest, capture)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.error_code == ErrorCode.EMPTY_COLLECTION.value


def test_collection_mismatch() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest(expected_collection=("tests/test_app.py::test_one",))
    capture = _make_capture()

    data = {"tests": [{"nodeid": "tests/test_app.py::test_other", "outcome": "passed"}]}
    outcome = parser.parse(json.dumps(data).encode("utf-8"), manifest, capture)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.error_code == ErrorCode.COLLECTION_MISMATCH.value


def test_disallowed_skip() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest(
        expected_collection=("tests/test_app.py::test_one",),
        permitted_skips=(),
    )
    capture = _make_capture()

    data = {"tests": [{"nodeid": "tests/test_app.py::test_one", "outcome": "skipped"}]}
    outcome = parser.parse(json.dumps(data).encode("utf-8"), manifest, capture)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.error_code == ErrorCode.COLLECTION_MISMATCH.value


def test_allowed_skip() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest(
        expected_collection=(
            "tests/test_app.py::test_one",
            "tests/test_app.py::test_optional",
        ),
        required_pass_ids=("tests/test_app.py::test_one",),
        permitted_skips=("tests/test_app.py::test_optional",),
    )
    capture = _make_capture(exit_code=0)

    data = {
        "tests": [
            {"nodeid": "tests/test_app.py::test_one", "outcome": "passed"},
            {"nodeid": "tests/test_app.py::test_optional", "outcome": "skipped"},
        ]
    }
    outcome = parser.parse(json.dumps(data).encode("utf-8"), manifest, capture)
    assert outcome.outcome == "accept"
    assert outcome.evaluation_validity == "valid"


def test_assertion_failure_reject() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest(
        expected_collection=("tests/test_app.py::test_one",),
        required_pass_ids=("tests/test_app.py::test_one",),
    )
    capture = _make_capture(exit_code=1)

    data = {"tests": [{"nodeid": "tests/test_app.py::test_one", "outcome": "failed"}]}
    outcome = parser.parse(json.dumps(data).encode("utf-8"), manifest, capture)
    assert outcome.outcome == "reject"
    assert outcome.evaluation_validity == "valid"


def test_all_passed_accept() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest(
        expected_collection=("tests/test_app.py::test_one",),
        required_pass_ids=("tests/test_app.py::test_one",),
    )
    capture = _make_capture(exit_code=0)

    data = {"tests": [{"nodeid": "tests/test_app.py::test_one", "outcome": "passed"}]}
    outcome = parser.parse(json.dumps(data).encode("utf-8"), manifest, capture)
    assert outcome.outcome == "accept"
    assert outcome.evaluation_validity == "valid"
    assert outcome.error_code is None


def test_contradictory_exit_with_passing_report() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest(
        expected_collection=("tests/test_app.py::test_one",),
        required_pass_ids=("tests/test_app.py::test_one",),
    )
    # Report says passed, but exit_code is 1 (e.g. runner crash during teardown)
    capture = _make_capture(exit_code=1)

    data = {"tests": [{"nodeid": "tests/test_app.py::test_one", "outcome": "passed"}]}
    outcome = parser.parse(json.dumps(data).encode("utf-8"), manifest, capture)
    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == "EXIT_REPORT_MISMATCH"


def test_malformed_test_entries() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest()
    capture = _make_capture()

    # tests is not a list
    data1 = {"tests": "not-a-list"}
    outcome1 = parser.parse(json.dumps(data1).encode("utf-8"), manifest, capture)
    assert outcome1.outcome == "invalid_evaluation"
    assert outcome1.error_code == ErrorCode.PARSER_ERROR.value

    # test entry is not a dict
    data2 = {"tests": ["not-a-dict"]}
    outcome2 = parser.parse(json.dumps(data2).encode("utf-8"), manifest, capture)
    assert outcome2.outcome == "invalid_evaluation"
    assert outcome2.error_code == ErrorCode.PARSER_ERROR.value

    # test entry missing nodeid or empty nodeid
    data3 = {"tests": [{"outcome": "passed"}]}
    outcome3 = parser.parse(json.dumps(data3).encode("utf-8"), manifest, capture)
    assert outcome3.outcome == "invalid_evaluation"
    assert outcome3.error_code == ErrorCode.PARSER_ERROR.value

    data4 = {"tests": [{"nodeid": "   ", "outcome": "passed"}]}
    outcome4 = parser.parse(json.dumps(data4).encode("utf-8"), manifest, capture)
    assert outcome4.outcome == "invalid_evaluation"
    assert outcome4.error_code == ErrorCode.PARSER_ERROR.value


def test_duration_parsing() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest()
    capture = _make_capture()

    # Valid duration
    data1 = {
        "tests": [
            {
                "nodeid": "tests/test_app.py::test_one",
                "outcome": "passed",
                "duration": 1.25,
            }
        ]
    }
    outcome1 = parser.parse(json.dumps(data1).encode("utf-8"), manifest, capture)
    assert outcome1.report is not None
    assert outcome1.report.results[0].duration == 1.25

    # Malformed duration should result in PARSER_ERROR but preserve duration as None in report
    data2 = {
        "tests": [
            {
                "nodeid": "tests/test_app.py::test_one",
                "outcome": "passed",
                "duration": "not-a-number",
            }
        ]
    }
    outcome2 = parser.parse(json.dumps(data2).encode("utf-8"), manifest, capture)
    assert outcome2.report is not None
    assert outcome2.report.results[0].duration is None
    assert outcome2.outcome == "invalid_evaluation"
    assert outcome2.error_code == ErrorCode.PARSER_ERROR.value

    # Null duration should safely retain None
    data3 = {
        "tests": [
            {
                "nodeid": "tests/test_app.py::test_one",
                "outcome": "passed",
                "duration": None,
            }
        ]
    }
    outcome3 = parser.parse(json.dumps(data3).encode("utf-8"), manifest, capture)
    assert outcome3.report is not None
    assert outcome3.report.results[0].duration is None


@pytest.mark.parametrize(
    ("report_bytes", "expected_outcome", "expected_error"),
    [
        (None, "invalid_evaluation", ErrorCode.EMPTY_COLLECTION.value),
        (b"{", "invalid_evaluation", ErrorCode.PARSER_ERROR.value),
        (b'{"tests": []}', "invalid_evaluation", ErrorCode.EMPTY_COLLECTION.value),
        (
            b'{"tests": [{"nodeid": "unexpected", "outcome": "passed"}]}',
            "invalid_evaluation",
            ErrorCode.COLLECTION_MISMATCH.value,
        ),
        (
            b'{"tests": [{"nodeid": "tests/test_app.py::test_one", "outcome": "passed"}]}',
            "accept",
            None,
        ),
    ],
    ids=["missing", "malformed", "empty-collection", "collection-mismatch", "passed"],
)
def test_report_parser_retains_available_evidence(
    report_bytes: bytes | None, expected_outcome: str, expected_error: str | None
) -> None:
    capture = replace(
        _make_capture(),
        stdout_hash="a" * 64,
        report_digest="b" * 64 if report_bytes is not None else None,
    )

    result = PytestReportParser().parse(report_bytes, _make_manifest(), capture)

    assert result.outcome == expected_outcome
    assert result.error_code == expected_error
    expected_digests = ("a" * 64,) if report_bytes is None else ("a" * 64, "b" * 64)
    assert result.evidence_digests == expected_digests


def test_duplicate_node_ids_are_invalid_without_collection_constraints() -> None:
    manifest = _make_manifest(expected_collection=(), required_pass_ids=())
    report = {
        "tests": [
            {"nodeid": "test_example.py::test_one", "outcome": "passed"},
            {"nodeid": "test_example.py::test_two", "outcome": "passed"},
            {"nodeid": "test_example.py::test_one", "outcome": "passed"},
        ]
    }
    capture = replace(_make_capture(), report_digest="c" * 64)

    outcome = PytestReportParser().parse(json.dumps(report).encode(), manifest, capture)

    assert outcome.outcome == "invalid_evaluation"
    assert outcome.evaluation_validity == "invalid"
    assert outcome.error_code == ErrorCode.PARSER_ERROR.value
    assert outcome.report is None
    assert outcome.evidence_digests == ("c" * 64,)


def test_vci_report_destination_requires_out_confinement(tmp_path: Path) -> None:
    from verifierci.evaluators import pytest_report

    out_root = tmp_path / "out"
    out_root.mkdir()
    outside_root = tmp_path / "workspace"
    outside_root.mkdir()

    # Allowed destination inside configured root
    allowed = pytest_report._validate_vci_report_path(
        str(out_root / "sub" / "report.json"), allowed_root=out_root
    )
    assert allowed == (out_root / "sub" / "report.json").resolve()

    # Reject empty, root directory itself, path outside root, and traversal
    with pytest.raises(pytest.UsageError, match="cannot be empty"):
        pytest_report._validate_vci_report_path("   ", allowed_root=out_root)

    with pytest.raises(pytest.UsageError, match="must name a file"):
        pytest_report._validate_vci_report_path(str(out_root), allowed_root=out_root)

    with pytest.raises(pytest.UsageError, match="must reside under"):
        pytest_report._validate_vci_report_path(
            str(outside_root / "report.json"), allowed_root=out_root
        )

    with pytest.raises(pytest.UsageError, match="path traversal"):
        pytest_report._validate_vci_report_path(
            str(out_root / ".." / "workspace" / "report.json"), allowed_root=out_root
        )

    # Reject default /out confinement when targeting /tmp
    with pytest.raises(pytest.UsageError, match="/out"):
        pytest_report._validate_vci_report_path("/tmp/escape.json")

    # Reject symlink target and symlinked parent directory inside out_root
    sym_target = out_root / "link_report.json"
    sym_target.symlink_to(outside_root / "target.json")
    with pytest.raises(pytest.UsageError, match="symlink"):
        pytest_report._validate_vci_report_path(str(sym_target), allowed_root=out_root)

    sym_dir = out_root / "link_dir"
    sym_dir.symlink_to(outside_root)
    with pytest.raises(pytest.UsageError, match="must reside under"):
        pytest_report._validate_vci_report_path(
            str(sym_dir / "report.json"), allowed_root=out_root
        )

    # Symlinked directory pointing inside out_root is still caught by segment symlink check
    inner_real = out_root / "real_inner"
    inner_real.mkdir()
    sym_inner = out_root / "inner_link"
    sym_inner.symlink_to(inner_real)
    with pytest.raises(pytest.UsageError, match="symlink"):
        pytest_report._validate_vci_report_path(
            str(sym_inner / "report.json"), allowed_root=out_root
        )

    # Symlinked root directory itself is rejected
    sym_root = tmp_path / "sym_out_root"
    sym_root.symlink_to(out_root)
    with pytest.raises(pytest.UsageError, match="symlink"):
        pytest_report._validate_vci_report_path(
            str(sym_root / "report.json"), allowed_root=sym_root
        )

    existing_dir = out_root / "dir_target"
    existing_dir.mkdir()
    with pytest.raises(pytest.UsageError, match="directory"):
        pytest_report._validate_vci_report_path(
            str(existing_dir), allowed_root=out_root
        )


def test_combine_phase_results_lifecycle_matrix() -> None:
    from verifierci.evaluators.pytest_report import combine_phase_results

    # Normal pass across setup/call/teardown
    res_pass = combine_phase_results(
        "t::pass",
        {
            "setup": {"outcome": "passed", "duration": 0.1},
            "call": {"outcome": "passed", "duration": 0.2},
            "teardown": {"outcome": "passed", "duration": 0.05},
        },
    )
    assert res_pass.status == "passed"
    assert res_pass.duration == pytest.approx(0.35)

    # Call failure -> failed
    res_fail = combine_phase_results(
        "t::fail",
        {
            "setup": {"outcome": "passed", "duration": 0.1},
            "call": {"outcome": "failed", "duration": 0.2},
            "teardown": {"outcome": "passed", "duration": 0.05},
        },
        failure_digest="d" * 64,
    )
    assert res_fail.status == "failed"
    assert res_fail.failure_digest == "d" * 64

    # Setup error -> error
    res_setup_err = combine_phase_results(
        "t::setup_err",
        {
            "setup": {"outcome": "failed", "duration": 0.1},
            "teardown": {"outcome": "passed", "duration": 0.05},
        },
    )
    assert res_setup_err.status == "error"

    # Teardown error overrides passing call -> error
    res_teardown_err = combine_phase_results(
        "t::teardown_err",
        {
            "setup": {"outcome": "passed", "duration": 0.1},
            "call": {"outcome": "passed", "duration": 0.2},
            "teardown": {"outcome": "failed", "duration": 0.05},
        },
    )
    assert res_teardown_err.status == "error"

    # Setup or runtime skip -> skipped
    res_skip_setup = combine_phase_results(
        "t::skip_setup",
        {
            "setup": {"outcome": "skipped", "duration": 0.01},
            "teardown": {"outcome": "passed", "duration": 0.01},
        },
    )
    assert res_skip_setup.status == "skipped"

    res_skip_call = combine_phase_results(
        "t::skip_call",
        {
            "setup": {"outcome": "passed"},
            "call": {"outcome": "skipped"},
            "teardown": {"outcome": "passed"},
        },
    )
    assert res_skip_call.status == "skipped"

    # xfail / xpass preserved explicitly
    res_xfail = combine_phase_results(
        "t::xfail",
        {
            "setup": {"outcome": "passed"},
            "call": {"outcome": "skipped", "wasxfail": "expected"},
            "teardown": {"outcome": "passed"},
        },
    )
    assert res_xfail.status == "xfail"

    res_xpass = combine_phase_results(
        "t::xpass",
        {
            "setup": {"outcome": "passed"},
            "call": {"outcome": "passed", "wasxfail": "unexpected"},
            "teardown": {"outcome": "passed"},
        },
    )
    assert res_xpass.status == "xpass"

    # Incomplete (setup passed, missing call) -> error
    res_missing_call = combine_phase_results(
        "t::missing_call",
        {"setup": {"outcome": "passed"}, "teardown": {"outcome": "passed"}},
    )
    assert res_missing_call.status == "error"


def test_real_pytest_plugin_emits_strict_test_report_and_failure_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from verifierci.evaluators import pytest_report

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    report_file = out_dir / "report.json"

    test_src = tmp_path / "test_suite.py"
    test_src.write_text(
        """\
import pytest

def test_ok():
    assert 1 + 1 == 2

def test_assertion_fail():
    assert 1 == 2, 'bad arithmetic'

@pytest.fixture
def broken_setup():
    raise RuntimeError('setup failure')

def test_setup_error(broken_setup):
    assert True

@pytest.fixture
def broken_teardown():
    yield
    raise RuntimeError('teardown failure')

def test_teardown_error(broken_teardown):
    assert True

@pytest.mark.skip(reason='skipped test')
def test_skipped():
    pass

@pytest.mark.xfail(reason='known bug')
def test_xfail():
    assert False

@pytest.mark.xfail(reason='fixed bug')
def test_xpass():
    assert True

@pytest.mark.parametrize('n', [1, 2])
def test_param(n):
    assert n > 0
""",
        encoding="utf-8",
    )

    monkeypatch.setattr(pytest_report, "_ALLOWED_REPORT_ROOT", out_dir)
    exit_code = pytest.main(
        [
            str(test_src),
            "-p",
            "verifierci.evaluators.pytest_report",
            f"--vci-report={report_file}",
            "-q",
            "-p",
            "no:cacheprovider",
        ]
    )
    assert exit_code != 0
    assert report_file.is_file()

    payload = json.loads(report_file.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.0.0"
    assert payload["completed"] is True
    assert payload["runner_error"] is None

    expected_nodes = [
        "test_suite.py::test_ok",
        "test_suite.py::test_assertion_fail",
        "test_suite.py::test_setup_error",
        "test_suite.py::test_teardown_error",
        "test_suite.py::test_skipped",
        "test_suite.py::test_xfail",
        "test_suite.py::test_xpass",
        "test_suite.py::test_param[1]",
        "test_suite.py::test_param[2]",
    ]
    assert [c.split("/")[-1] for c in payload["collected_ids"]] == expected_nodes

    by_short_id = {r["test_id"].split("/")[-1]: r for r in payload["results"]}
    assert by_short_id["test_suite.py::test_ok"]["status"] == "passed"
    assert by_short_id["test_suite.py::test_assertion_fail"]["status"] == "failed"
    assert by_short_id["test_suite.py::test_setup_error"]["status"] == "error"
    assert by_short_id["test_suite.py::test_teardown_error"]["status"] == "error"
    assert by_short_id["test_suite.py::test_skipped"]["status"] == "skipped"
    assert by_short_id["test_suite.py::test_xfail"]["status"] == "xfail"
    assert by_short_id["test_suite.py::test_xpass"]["status"] == "xpass"
    assert by_short_id["test_suite.py::test_param[1]"]["status"] == "passed"
    assert by_short_id["test_suite.py::test_param[2]"]["status"] == "passed"

    # Failure-text artifacts are hashed and persisted under failures/
    fail_digest = by_short_id["test_suite.py::test_assertion_fail"]["failure_digest"]
    assert isinstance(fail_digest, str) and len(fail_digest) == 64
    failure_file = out_dir / "failures" / f"{fail_digest}.txt"
    assert failure_file.is_file()
    assert "bad arithmetic" in failure_file.read_text(encoding="utf-8")


def test_real_pytest_plugin_records_collection_error_as_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from verifierci.evaluators import pytest_report

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    report_file = out_dir / "report.json"

    bad_test = tmp_path / "test_broken_syntax.py"
    bad_test.write_text("def broken(:\n    pass\n", encoding="utf-8")

    monkeypatch.setattr(pytest_report, "_ALLOWED_REPORT_ROOT", out_dir)
    exit_code = pytest.main(
        [
            str(bad_test),
            "-p",
            "verifierci.evaluators.pytest_report",
            f"--vci-report={report_file}",
            "-q",
            "-p",
            "no:cacheprovider",
        ]
    )
    assert exit_code != 0
    payload = json.loads(report_file.read_text(encoding="utf-8"))
    assert payload["completed"] is False
    assert payload["runner_error"] is not None

    manifest = _make_manifest(
        expected_collection=("test_broken_syntax.py::test_ok",),
        required_pass_ids=("test_broken_syntax.py::test_ok",),
    )
    parsed = PytestReportParser().parse(
        report_file.read_bytes(), manifest, _make_capture(exit_code=exit_code)
    )
    assert parsed.outcome == "invalid_evaluation"
    assert parsed.evaluation_validity == "invalid"


def test_strict_test_report_parsing_and_undeclared_states() -> None:
    parser = PytestReportParser()

    # 1. Strict TestReport happy path
    manifest = _make_manifest(
        expected_collection=("tests/a.py::test_1", "tests/a.py::test_2"),
        required_pass_ids=("tests/a.py::test_1",),
    )
    first_result: dict[str, Any] = {
        "test_id": "tests/a.py::test_1",
        "status": "passed",
        "duration": 0.1,
        "failure_digest": None,
    }
    strict_pass: dict[str, Any] = {
        "schema_version": "1.0.0",
        "collected_ids": ["tests/a.py::test_1", "tests/a.py::test_2"],
        "results": [
            first_result,
            {
                "test_id": "tests/a.py::test_2",
                "status": "passed",
                "duration": 0.2,
                "failure_digest": None,
            },
        ],
        "completed": True,
        "runner_error": None,
    }
    outcome = parser.parse(
        json.dumps(strict_pass).encode("utf-8"), manifest, _make_capture(exit_code=0)
    )
    assert outcome.outcome == "accept"
    assert outcome.evaluation_validity == "valid"
    assert outcome.error_code is None

    # 2. Undeclared xfail / xpass must NOT produce accept even with exit_code 0
    for special_status in ("xfail", "xpass"):
        strict_special = {
            **strict_pass,
            "results": [
                first_result,
                {
                    "test_id": "tests/a.py::test_2",
                    "status": special_status,
                    "duration": 0.1,
                    "failure_digest": None,
                },
            ],
        }
        res = parser.parse(
            json.dumps(strict_special).encode("utf-8"),
            manifest,
            _make_capture(exit_code=0),
        )
        assert res.outcome == "invalid_evaluation"
        assert res.evaluation_validity == "invalid"
        assert res.error_code == ErrorCode.COLLECTION_MISMATCH.value

    # 3. Setup/teardown error -> invalid_evaluation (not assertion reject)
    strict_error = {
        **strict_pass,
        "results": [
            first_result,
            {
                "test_id": "tests/a.py::test_2",
                "status": "error",
                "duration": 0.1,
                "failure_digest": None,
            },
        ],
    }
    res_err = parser.parse(
        json.dumps(strict_error).encode("utf-8"), manifest, _make_capture(exit_code=1)
    )
    assert res_err.outcome == "invalid_evaluation"
    assert res_err.evaluation_validity == "invalid"
    assert res_err.error_code == ErrorCode.PARSER_ERROR.value


def test_parser_rejects_malformed_and_inventory_violations() -> None:
    parser = PytestReportParser()
    manifest = _make_manifest(
        expected_collection=("t1", "t2"),
        required_pass_ids=("t1", "t2"),
    )

    # Fake reward JSON without tests or results/collected_ids
    fake_reward = parser.parse(
        b'{"result": "pass"}', manifest, _make_capture(exit_code=0)
    )
    assert fake_reward.outcome == "invalid_evaluation"
    assert fake_reward.error_code == ErrorCode.PARSER_ERROR.value

    # Duplicate JSON keys rejected
    dup_json = parser.parse(
        b'{"tests": [], "tests": [{"nodeid": "t1", "outcome": "passed"}]}',
        manifest,
        _make_capture(exit_code=0),
    )
    assert dup_json.outcome == "invalid_evaluation"
    assert dup_json.error_code == ErrorCode.PARSER_ERROR.value

    # Unknown outcome status is malformed (never silently treated as reject)
    bad_status = parser.parse(
        json.dumps(
            {
                "tests": [
                    {"nodeid": "t1", "outcome": "passed"},
                    {"nodeid": "t2", "outcome": "mystery_status"},
                ]
            }
        ).encode("utf-8"),
        manifest,
        _make_capture(exit_code=0),
    )
    assert bad_status.outcome == "invalid_evaluation"
    assert bad_status.error_code == ErrorCode.PARSER_ERROR.value

    # Boolean duration rejected as PARSER_ERROR
    bool_dur = parser.parse(
        json.dumps(
            {
                "tests": [
                    {"nodeid": "t1", "outcome": "passed", "duration": True},
                    {"nodeid": "t2", "outcome": "passed", "duration": 0.1},
                ]
            }
        ).encode("utf-8"),
        manifest,
        _make_capture(exit_code=0),
    )
    assert bool_dur.outcome == "invalid_evaluation"
    assert bool_dur.error_code == ErrorCode.PARSER_ERROR.value

    # Empty manifest expected_collection rejected
    empty_manifest = _make_manifest(expected_collection=(), required_pass_ids=())
    res_empty_exp = parser.parse(
        json.dumps({"tests": [{"nodeid": "t1", "outcome": "passed"}]}).encode("utf-8"),
        empty_manifest,
        _make_capture(exit_code=0),
    )
    assert res_empty_exp.outcome == "invalid_evaluation"
    assert res_empty_exp.error_code == ErrorCode.EMPTY_COLLECTION.value

    # Missing required_pass_ids from expected_collection / report -> invalid_evaluation
    missing_req_manifest = _make_manifest(
        expected_collection=("t1", "t2"),
        required_pass_ids=("t1", "t2", "t_missing"),
    )
    res_missing_req = parser.parse(
        json.dumps(
            {
                "tests": [
                    {"nodeid": "t1", "outcome": "passed"},
                    {"nodeid": "t2", "outcome": "passed"},
                ]
            }
        ).encode("utf-8"),
        missing_req_manifest,
        _make_capture(exit_code=0),
    )
    assert res_missing_req.outcome == "invalid_evaluation"
    assert res_missing_req.error_code == ErrorCode.COLLECTION_MISMATCH.value

    # Contradictory exit 0 with failed report -> reject (valid) + EXIT_REPORT_MISMATCH
    res_contradict = parser.parse(
        json.dumps(
            {
                "tests": [
                    {"nodeid": "t1", "outcome": "passed"},
                    {"nodeid": "t2", "outcome": "failed"},
                ]
            }
        ).encode("utf-8"),
        manifest,
        _make_capture(exit_code=0),
    )
    assert res_contradict.outcome == "reject"
    assert res_contradict.evaluation_validity == "valid"
    assert res_contradict.error_code == ErrorCode.EXIT_REPORT_MISMATCH.value

    # Pytest-json-report phase dict format
    res_phases = parser.parse(
        json.dumps(
            {
                "tests": [
                    {
                        "nodeid": "t1",
                        "setup": {"outcome": "passed", "duration": 0.1},
                        "call": {"outcome": "passed", "duration": 0.2},
                        "teardown": {"outcome": "passed", "duration": 0.05},
                    },
                    {
                        "nodeid": "t2",
                        "setup": {"outcome": "passed", "duration": 0.1},
                        "call": {"outcome": "passed", "duration": 0.2},
                        "teardown": {"outcome": "failed", "duration": 0.05},
                    },
                ]
            }
        ).encode("utf-8"),
        manifest,
        _make_capture(exit_code=1),
    )
    assert res_phases.outcome == "invalid_evaluation"
    assert res_phases.error_code == ErrorCode.PARSER_ERROR.value


def test_failure_artifact_truncation_and_oversized_report_bounding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from verifierci.evaluators import pytest_report

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    monkeypatch.setattr(pytest_report, "_ALLOWED_REPORT_ROOT", out_dir)
    monkeypatch.setattr(pytest_report, "MAX_FAILURE_TEXT_BYTES", 64)

    digest = pytest_report._write_failure_artifact(out_dir, "A" * 200)
    artifact = out_dir / "failures" / f"{digest}.txt"
    assert artifact.is_file()
    raw = artifact.read_bytes()
    assert len(raw) <= 64
    assert b"[truncated]" in raw

    # Oversized serialized TestReport triggers ARTIFACT_LIMIT bounded JSON report
    monkeypatch.setattr(pytest_report, "MAX_REPORT_BYTES", 200)
    report_file = out_dir / "bounded.json"
    test_src = tmp_path / "test_bounded.py"
    test_src.write_text(
        "def test_long_named_case_one():\n    assert True\n"
        "def test_long_named_case_two():\n    assert True\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(pytest_report, "_ALLOWED_REPORT_ROOT", out_dir)
    pytest.main(
        [
            str(test_src),
            "-p",
            "verifierci.evaluators.pytest_report",
            f"--vci-report={report_file}",
            "-q",
            "-p",
            "no:cacheprovider",
        ]
    )
    bounded_payload = json.loads(report_file.read_text(encoding="utf-8"))
    assert bounded_payload["completed"] is False
    assert ErrorCode.ARTIFACT_LIMIT.value in (bounded_payload["runner_error"] or "")


def test_strict_report_malformed_and_inventory_edge_cases() -> None:
    from verifierci.evaluators import pytest_report

    parser = PytestReportParser()
    manifest = _make_manifest(expected_collection=("t1",), required_pass_ids=("t1",))

    # Unsupported schema version
    bad_ver = {
        "schema_version": "99.0",
        "collected_ids": ["t1"],
        "results": [
            {
                "test_id": "t1",
                "status": "passed",
                "duration": 0.1,
                "failure_digest": None,
            }
        ],
        "completed": True,
        "runner_error": None,
    }
    res_ver = parser.parse(json.dumps(bad_ver).encode(), manifest, _make_capture())
    assert res_ver.outcome == "invalid_evaluation"
    assert res_ver.error_code == ErrorCode.PARSER_ERROR.value

    # Duplicate collected_ids, duplicate results, and mismatched collected_ids vs results
    for bad_strict in (
        {
            "schema_version": "1.0.0",
            "collected_ids": ["t1", "t1"],
            "results": [{"test_id": "t1", "status": "passed"}],
            "completed": True,
            "runner_error": None,
        },
        {
            "schema_version": "1.0.0",
            "collected_ids": ["t1"],
            "results": [
                {"test_id": "t1", "status": "passed"},
                {"test_id": "t1", "status": "passed"},
            ],
            "completed": True,
            "runner_error": None,
        },
        {
            "schema_version": "1.0.0",
            "collected_ids": ["t1"],
            "results": [{"test_id": "t1", "status": "passed", "duration": "bad"}],
            "completed": True,
            "runner_error": None,
        },
        {
            "schema_version": "1.0.0",
            "collected_ids": ["t1"],
            "results": "not-a-list",
            "completed": True,
            "runner_error": None,
        },
    ):
        r = parser.parse(json.dumps(bad_strict).encode(), manifest, _make_capture())
        assert r.outcome == "invalid_evaluation"
        assert r.error_code == ErrorCode.PARSER_ERROR.value

    # Collected IDs mismatch results IDs -> COLLECTION_MISMATCH
    mismatch_res = {
        "schema_version": "1.0.0",
        "collected_ids": ["t1"],
        "results": [],
        "completed": True,
        "runner_error": None,
    }
    r_empty = parser.parse(json.dumps(mismatch_res).encode(), manifest, _make_capture())
    assert r_empty.outcome == "invalid_evaluation"
    assert r_empty.error_code == ErrorCode.EMPTY_COLLECTION.value

    manifest_two = _make_manifest(
        expected_collection=("t1", "t2"), required_pass_ids=("t1",)
    )
    mismatch_ids = {
        "schema_version": "1.0.0",
        "collected_ids": ["t1", "t2"],
        "results": [{"test_id": "t1", "status": "passed"}],
        "completed": True,
        "runner_error": None,
    }
    r_mismatch = parser.parse(
        json.dumps(mismatch_ids).encode(), manifest_two, _make_capture()
    )
    assert r_mismatch.outcome == "invalid_evaluation"
    assert r_mismatch.error_code == ErrorCode.COLLECTION_MISMATCH.value

    # Duplicate expected_collection in manifest and overlapping required/permitted_skips
    dup_manifest = _make_manifest(
        expected_collection=("t1", "t1"), required_pass_ids=("t1",)
    )
    ok_strict = {
        "schema_version": "1.0.0",
        "collected_ids": ["t1"],
        "results": [{"test_id": "t1", "status": "passed"}],
        "completed": True,
        "runner_error": None,
    }
    assert (
        parser.parse(
            json.dumps(ok_strict).encode(), dup_manifest, _make_capture()
        ).error_code
        == ErrorCode.COLLECTION_MISMATCH.value
    )

    overlap_manifest = _make_manifest(
        expected_collection=("t1",),
        required_pass_ids=("t1",),
        permitted_skips=("t1",),
    )
    assert (
        parser.parse(
            json.dumps(ok_strict).encode(), overlap_manifest, _make_capture()
        ).error_code
        == ErrorCode.COLLECTION_MISMATCH.value
    )

    # Inactive hook calls are safe no-ops
    assert pytest_report._current_state() is None
    pytest_report.pytest_collection_finish(object())
    pytest_report.pytest_runtest_logreport(object())
    pytest_report.pytest_collectreport(object())
    pytest_report.pytest_internalerror("err", None)
    pytest_report.pytest_sessionfinish(object(), 0)
    pytest_report.pytest_unconfigure(object())


def test_review_fixes_duration_phases_collectors_and_interruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from verifierci.evaluators import pytest_report
    from verifierci.evaluators.pytest_report import combine_phase_results
    from verifierci.execution.outcomes import parse_capture
    from verifierci.models.protocol import decode_record, encode_record

    parser = PytestReportParser()
    manifest = _make_manifest(expected_collection=("t1",), required_pass_ids=("t1",))

    # 1. Overflow integer duration routes to invalid_evaluation/PARSER_ERROR; normal int passes
    overflow_payload = (
        b'{"tests": [{"nodeid": "t1", "outcome": "passed", "duration": '
        + b"1"
        + b"0" * 400
        + b"}]}"
    )
    res_overflow = parse_capture(_make_capture(exit_code=0), manifest, overflow_payload)
    assert res_overflow.outcome == "invalid_evaluation"
    assert res_overflow.evaluation_validity == "invalid"
    assert res_overflow.error_code == ErrorCode.PARSER_ERROR.value

    ok_int_payload = (
        b'{"tests": [{"nodeid": "t1", "outcome": "passed", "duration": 2}]}'
    )
    res_int = parse_capture(_make_capture(exit_code=0), manifest, ok_int_payload)
    assert res_int.outcome == "accept"
    assert res_int.report is not None and res_int.report.results[0].duration == 2.0

    # 2. Skipped teardown does not override failed call; teardown error beats call fail
    res_call_fail_skip_td = combine_phase_results(
        "t1",
        {
            "setup": {"outcome": "passed"},
            "call": {"outcome": "failed"},
            "teardown": {"outcome": "skipped"},
        },
    )
    assert res_call_fail_skip_td.status == "failed"

    res_pass_skip_td = combine_phase_results(
        "t1",
        {
            "setup": {"outcome": "passed"},
            "call": {"outcome": "passed"},
            "teardown": {"outcome": "skipped"},
        },
    )
    assert res_pass_skip_td.status == "skipped"

    # 3. Strict XPASS preserved as xpass (not plain failed)
    res_strict_xpass = combine_phase_results(
        "t1",
        {
            "setup": {"outcome": "passed"},
            "call": {"outcome": "failed", "longrepr": "[XPASS(strict)] expected fail"},
            "teardown": {"outcome": "passed"},
        },
    )
    assert res_strict_xpass.status == "xpass"

    # Real pytest strict xpass via plugin -> xpass -> invalid_evaluation under manifest
    out_dir = tmp_path / "out_strict"
    out_dir.mkdir()
    strict_report = out_dir / "strict_xpass.json"
    strict_src = tmp_path / "test_strict_xp.py"
    strict_src.write_text(
        "import pytest\n\n@pytest.mark.xfail(reason='strict xp', strict=True)\ndef test_xp():\n    assert True\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(pytest_report, "_ALLOWED_REPORT_ROOT", out_dir)
    rc = pytest.main(
        [
            str(strict_src),
            "-p",
            "verifierci.evaluators.pytest_report",
            f"--vci-report={strict_report}",
            "-q",
            "-p",
            "no:cacheprovider",
        ]
    )
    assert rc == 1
    strict_data = json.loads(strict_report.read_text(encoding="utf-8"))
    assert strict_data["results"][0]["status"] == "xpass"
    xp_node = strict_data["collected_ids"][0]
    xp_manifest = _make_manifest(
        expected_collection=(xp_node,), required_pass_ids=(xp_node,)
    )
    parsed_xp = parse_capture(
        _make_capture(exit_code=rc), xp_manifest, strict_report.read_bytes()
    )
    assert parsed_xp.outcome == "invalid_evaluation"
    assert parsed_xp.error_code == ErrorCode.COLLECTION_MISMATCH.value

    # Round-trip ParsedOutcome carrying TestReport with status="xpass" under schema 1.0.0
    decoded_outcome = decode_record("ParsedOutcome", encode_record(parsed_xp))
    assert decoded_outcome == parsed_xp

    # 4. Phase-dict invalid duration (e.g. True) propagates as PARSER_ERROR
    bad_phase_dur = {
        "tests": [
            {
                "nodeid": "t1",
                "setup": {"outcome": "passed", "duration": True},
                "call": {"outcome": "passed"},
                "teardown": {"outcome": "passed"},
            }
        ]
    }
    res_phase_dur = parser.parse(
        json.dumps(bad_phase_dur).encode(), manifest, _make_capture(exit_code=0)
    )
    assert res_phase_dur.outcome == "invalid_evaluation"
    assert res_phase_dur.error_code == ErrorCode.PARSER_ERROR.value

    # 5. Non-mapping phase field alongside flat outcome -> PARSER_ERROR; null phases fall back cleanly
    bad_phase_type = {
        "tests": [{"nodeid": "t1", "setup": "corrupt", "outcome": "passed"}]
    }
    res_bad_phase = parser.parse(
        json.dumps(bad_phase_type).encode(), manifest, _make_capture(exit_code=0)
    )
    assert res_bad_phase.outcome == "invalid_evaluation"
    assert res_bad_phase.error_code == ErrorCode.PARSER_ERROR.value

    null_phase = {
        "tests": [{"nodeid": "t1", "setup": None, "call": None, "outcome": "passed"}]
    }
    res_null_phase = parser.parse(
        json.dumps(null_phase).encode(), manifest, _make_capture(exit_code=0)
    )
    assert res_null_phase.outcome == "accept"

    # 6. pytest-json-report item-level xpassed/xfailed preserve setup/teardown errors first
    for item_out, expected_status in (("xfailed", "xfail"), ("xpassed", "xpass")):
        rep = {
            "tests": [
                {
                    "nodeid": "t1",
                    "outcome": item_out,
                    "setup": {"outcome": "passed"},
                    "call": {
                        "outcome": "skipped" if item_out == "xfailed" else "passed"
                    },
                    "teardown": {"outcome": "passed"},
                }
            ]
        }
        r_item = parser.parse(
            json.dumps(rep).encode(), manifest, _make_capture(exit_code=0)
        )
        assert r_item.outcome == "invalid_evaluation"
        assert r_item.report is not None
        assert r_item.report.results[0].status == expected_status

    teardown_err_over_xpass = {
        "tests": [
            {
                "nodeid": "t1",
                "outcome": "xpassed",
                "setup": {"outcome": "passed"},
                "call": {"outcome": "passed"},
                "teardown": {"outcome": "failed"},
            }
        ]
    }
    r_td_err = parser.parse(
        json.dumps(teardown_err_over_xpass).encode(),
        manifest,
        _make_capture(exit_code=1),
    )
    assert r_td_err.outcome == "invalid_evaluation"
    assert r_td_err.error_code == ErrorCode.PARSER_ERROR.value
    assert r_td_err.report is not None
    assert r_td_err.report.results[0].status == "error"

    # 7. collectors failure treated as PARSER_ERROR execution failure rather than EMPTY_COLLECTION
    coll_fail = {
        "collectors": [{"nodeid": "tests/test_bad.py", "outcome": "failed"}],
        "tests": [],
    }
    r_coll = parser.parse(
        json.dumps(coll_fail).encode(), manifest, _make_capture(exit_code=2)
    )
    assert r_coll.outcome == "invalid_evaluation"
    assert r_coll.error_code == ErrorCode.PARSER_ERROR.value

    # 8. Interrupted execution (capture exit_code=2 or exitcode=2) never returns valid reject
    fail_report = {"tests": [{"nodeid": "t1", "outcome": "failed"}]}
    r_interrupted = parser.parse(
        json.dumps(fail_report).encode(), manifest, _make_capture(exit_code=2)
    )
    assert r_interrupted.outcome == "invalid_evaluation"
    assert r_interrupted.evaluation_validity == "invalid"
    assert r_interrupted.error_code == ErrorCode.CANCELLED.value

    fail_exitcode_2 = {
        "exitcode": 2,
        "tests": [{"nodeid": "t1", "outcome": "failed"}],
    }
    r_interrupted_json = parser.parse(
        json.dumps(fail_exitcode_2).encode(), manifest, _make_capture(exit_code=1)
    )
    assert r_interrupted_json.outcome == "invalid_evaluation"
    assert r_interrupted_json.error_code == ErrorCode.PARSER_ERROR.value

    # 9. MAX_REPORT_BYTES enforced before json.loads
    oversized = b" " * (pytest_report.MAX_REPORT_BYTES + 1)
    dec_rep, dec_err = parser.decode_report(oversized)
    assert dec_rep is None
    assert dec_err == ErrorCode.ARTIFACT_LIMIT.value


def test_review_fixes_path_ancestors_confinement_artifacts_and_nested_sessions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    from verifierci.evaluators import pytest_report

    out_root = tmp_path / "out"
    out_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    # 1. Existing non-directory ancestor (regular file) rejected upfront
    file_anc = out_root / "regular_file"
    file_anc.write_text("not a dir", encoding="utf-8")
    with pytest.raises(pytest.UsageError, match="not a directory"):
        pytest_report._validate_vci_report_path(
            str(file_anc / "sub" / "report.json"), allowed_root=out_root
        )
    # Missing ancestor directories remain allowed
    missing_nested = pytest_report._validate_vci_report_path(
        str(out_root / "new_a" / "new_b" / "report.json"), allowed_root=out_root
    )
    assert missing_nested == (out_root / "new_a" / "new_b" / "report.json").resolve()

    # 2. Explicit empty --vci-report="" calls validation and raises UsageError (not silent pass)
    class _MockConfig:
        def __init__(self, opt_val: object) -> None:
            self._opt_val = opt_val

        def getoption(self, _name: str, default: object = None) -> object:
            return self._opt_val

    empty_cfg = _MockConfig("")
    with pytest.raises(pytest.UsageError, match="cannot be empty"):
        pytest_report.pytest_configure(empty_cfg)

    # 3. Nested pytest session without --vci-report stays isolated from outer session
    outer_cfg = _MockConfig(str(out_root / "outer.json"))
    inner_cfg = _MockConfig(None)
    monkeypatch.setattr(pytest_report, "_ALLOWED_REPORT_ROOT", out_root)
    pytest_report.pytest_configure(outer_cfg)
    try:
        outer_state = pytest_report._current_state(outer_cfg)
        assert outer_state is not None
        pytest_report.pytest_configure(inner_cfg)
        try:

            class _FakeSession:
                def __init__(self, config: object) -> None:
                    self.config = config
                    self.items: list[object] = []

            assert pytest_report._current_state(_FakeSession(inner_cfg)) is None
            assert pytest_report._current_state() is None
            assert pytest_report._current_state(outer_cfg) is outer_state
        finally:
            pytest_report.pytest_unconfigure(inner_cfg)
        # Outer state restored after inner session finishes
        assert pytest_report._current_state() is outer_state
    finally:
        pytest_report.pytest_unconfigure(outer_cfg)
    assert pytest_report._current_state() is None

    # 4. TOCTOU dir_fd confinement catches post-validation symlink swap in subdir
    sub_dir = out_root / "swap_sub"
    sub_dir.mkdir()
    validated = pytest_report._validate_vci_report_path(
        str(sub_dir / "report.json"), allowed_root=out_root
    )
    sub_dir.rmdir()
    sub_dir.symlink_to(outside)
    with pytest.raises(OSError):
        pytest_report._atomic_write_bytes(validated, b"{}", allowed_root=out_root)

    # 5. Failure artifact reuse only when regular file with matching bytes; stale replaced; dir rejected
    text = "expected failure body"
    expected_bytes = text.encode("utf-8")
    digest = hashlib.sha256(expected_bytes).hexdigest()
    failures_dir = out_root / "failures"
    failures_dir.mkdir(exist_ok=True)
    art_path = failures_dir / f"{digest}.txt"

    # Stale content at digest path gets atomically replaced
    art_path.write_bytes(b"corrupted stale bytes")
    returned_digest = pytest_report._write_failure_artifact(
        out_root, text, allowed_root=out_root
    )
    assert returned_digest == digest
    assert art_path.read_bytes() == expected_bytes

    # Non-regular directory at digest path raises OSError instead of returning unverified digest
    art_path.unlink()
    art_path.mkdir()
    with pytest.raises(OSError, match="not a regular file"):
        pytest_report._write_failure_artifact(out_root, text, allowed_root=out_root)
