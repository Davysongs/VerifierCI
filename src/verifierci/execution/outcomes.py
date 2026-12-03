"""Execution outcome models and classification.

SDD Section 5: verifierci.execution.outcomes.
SDD Section 7.5: Classification Precedence.
Deterministic mapping of low-level execution captures and test reports into
typed domain outcomes.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Literal

from verifierci.errors import ErrorCode
from verifierci.evaluators.pytest_report import (
    PARSER_ID,
    PytestReportParser,
    validate_collection,
)
from verifierci.models.protocol import ExecutionCapture, ParsedOutcome, TestReport
from verifierci.models.verifier import VerifierManifest

_TIER_2_CODES: frozenset[str] = frozenset(
    {
        ErrorCode.PATCH_ERROR.value,
        ErrorCode.PROTECTION_ERROR.value,
        ErrorCode.VALIDATION_ERROR.value,
        ErrorCode.BUILD_ERROR.value,
        ErrorCode.PATH_TRAVERSAL_ERROR.value,
    }
)

_TIER_3_CODES: frozenset[str] = frozenset(
    {
        ErrorCode.CANCELLED.value,
        ErrorCode.TIMEOUT.value,
        ErrorCode.RESOURCE_EXHAUSTED.value,
        ErrorCode.ARTIFACT_LIMIT.value,
    }
)


@dataclass(frozen=True)
class ExecutionOutcome:
    """Execution outcome for a planned job."""

    task_id: str
    exit_code: int
    output: str = ""


def verify_collection(report: TestReport, manifest: VerifierManifest) -> None:
    """Verify `TestReport` inventory, completeness, required IDs, and skip policy.

    SDD Section 5 (`verifierci.execution.outcomes.verify_collection`):
    Raises `ValidationError` when expected/observed collections are empty,
    contain duplicates, omit expected or required pass IDs, include unknown
    IDs, report runner errors/incompleteness, contain prohibited skips, or
    preserve undeclared xfail/xpass states.
    """
    validate_collection(report, manifest)


def _non_valid(
    error_code: str,
    evidence_digests: tuple[str, ...],
    *,
    outcome: Literal["invalid_evaluation", "error"] = "invalid_evaluation",
    report: TestReport | None = None,
) -> ParsedOutcome:
    """Build an invalid `ParsedOutcome` carrying typed error code and evidence."""
    return ParsedOutcome(
        outcome=outcome,
        evaluation_validity="invalid",
        error_code=error_code,
        report=report,
        evidence_digests=evidence_digests,
    )


def _tier_2_code(runtime_error: str) -> str:
    """Normalize Tier 2 patch, traversal, or build error code."""
    if runtime_error == ErrorCode.BUILD_ERROR.value:
        return ErrorCode.BUILD_ERROR.value
    if runtime_error == ErrorCode.PATH_TRAVERSAL_ERROR.value:
        return ErrorCode.PATH_TRAVERSAL_ERROR.value
    return ErrorCode.PATCH_ERROR.value


def _is_tier_2_runtime_error(runtime_error: str) -> bool:
    """Return True when `runtime_error` belongs to Tier 2 patch/build failures."""
    return runtime_error in _TIER_2_CODES or "patch" in runtime_error.lower()


def _tier_3_error_code(capture: ExecutionCapture) -> str | None:
    """Return the highest-precedence Tier 3 error code, or None if absent."""
    flags = (
        (capture.cancelled, ErrorCode.CANCELLED.value),
        (capture.timed_out, ErrorCode.TIMEOUT.value),
        (bool(capture.oom_killed), ErrorCode.RESOURCE_EXHAUSTED.value),
        (capture.truncated, ErrorCode.ARTIFACT_LIMIT.value),
    )
    for condition, code in flags:
        if condition:
            return code
    if capture.runtime_error in _TIER_3_CODES:
        return capture.runtime_error
    return None


def parse_capture(
    capture: ExecutionCapture,
    manifest: VerifierManifest,
    report_bytes: bytes | None = None,
) -> ParsedOutcome:
    """Parse execution capture into a domain ParsedOutcome per SDD Section 7.5 precedence.

    Precedence Hierarchy:
    1. Infrastructure/runtime failures (`error` / `invalid`)
    2. Patch application, traversal, or build failures (`invalid_evaluation` / `invalid`)
    3. Timeouts, cancellations, OOM, or truncated output caps (`invalid_evaluation` / `invalid`)
    4. Missing/malformed reports, duplicate IDs, forbidden skips, undeclared xfail/xpass,
       or collection mismatches (`invalid_evaluation` / `invalid`)
    5. Complete reports containing assertion failures (`reject` / `valid`, recording
       `EXIT_REPORT_MISMATCH` if wrapper exited 0)
    6. Complete reports with all scored tests passed and matching exit protocol (`accept` / `valid`)
    7. Unclassified execution or unsupported parser (`invalid_evaluation` / `invalid`)
    """
    evidence_digests: tuple[str, ...] = tuple(
        h
        for h in (capture.stdout_hash, capture.stderr_hash, capture.report_digest)
        if h is not None
    )

    runtime_err = capture.runtime_error
    if runtime_err is not None and (
        runtime_err == ErrorCode.DIGEST_MISMATCH.value
        or runtime_err.startswith(ErrorCode.DIGEST_MISMATCH.value)
    ):
        return _non_valid(
            ErrorCode.DIGEST_MISMATCH.value,
            evidence_digests,
            outcome="error",
        )

    # 1. Infrastructure / runtime failures (precedes patch/build/timeout)
    if runtime_err:
        is_tier_2 = _is_tier_2_runtime_error(runtime_err)
        is_tier_3 = runtime_err in _TIER_3_CODES
        if not is_tier_2 and not is_tier_3:
            return _non_valid(runtime_err, evidence_digests, outcome="error")

        # 2. Patch application / path traversal / build errors from runtime_error
        if is_tier_2:
            return _non_valid(_tier_2_code(runtime_err), evidence_digests)

    # 2b. Isolated build failure from build_exit_code (precedes Tier 3 limits)
    if capture.build_exit_code is not None and capture.build_exit_code != 0:
        return _non_valid(ErrorCode.BUILD_ERROR.value, evidence_digests)

    # 3. Cancellations, timeouts, OOM kills, and output truncation limits
    tier_3 = _tier_3_error_code(capture)
    if tier_3 is not None:
        return _non_valid(tier_3, evidence_digests)

    # 4-6. Structured report evaluation (Tiers 4, 5, and 6)
    if manifest.parser_id == PARSER_ID:
        try:
            result = PytestReportParser().parse(report_bytes, manifest, capture)
        except Exception:  # noqa: BLE001 - SDD §7.5 boundary: internal parser crash -> error/PARSER_ERROR
            return _non_valid(
                ErrorCode.PARSER_ERROR.value,
                evidence_digests,
                outcome="error",
            )
        if not result.evidence_digests and evidence_digests:
            return dataclasses.replace(result, evidence_digests=evidence_digests)
        return result

    # 7. Unclassified execution or unsupported parser
    return _non_valid(ErrorCode.PARSER_ERROR.value, evidence_digests)


__all__ = [
    "ExecutionOutcome",
    "parse_capture",
    "verify_collection",
]
