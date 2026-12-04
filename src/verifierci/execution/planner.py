"""Execution planning and job expansion primitives (Phase 2).

SDD Section 2.2, Section 4.1, Section 4.4, and Section 5: verifierci.execution.planner.
Pure planning functions that validate AuditOptions, TaskPins, and PatchPanel records,
construct an immutable AuditManifest, and deterministically expand bounded Jobs.
"""

from __future__ import annotations

import dataclasses
import hashlib
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from verifierci.errors import ErrorCode, ProtectionError, ValidationError
from verifierci.models.panel import PatchPanel
from verifierci.models.protocol import AuditOptions, Job, SandboxPolicy, TaskPin
from verifierci.models.result import AuditManifest
from verifierci.models.task import canonical_bytes


def _file_or_name_hash(path_str: str) -> str:
    """Hash readable file bytes when available, else hash the path string."""
    try:
        p = Path(path_str)
        if p.is_file() and not p.is_symlink():
            return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        pass
    return hashlib.sha256(path_str.encode("utf-8")).hexdigest()


def _require_non_empty_str(value: object, field_name: str) -> str:
    """Validate `value` is a non-empty, non-whitespace string."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(
            f"{field_name} cannot be empty.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )
    return value


def _require_int(value: object, field_name: str) -> int:
    """Validate `value` is a true int (excluding booleans)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(
            f"{field_name} must be an integer, got {type(value).__name__}.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )
    return value


def job_id(
    run_id: str,
    task_key: str,
    case_id: str,
    verifier_key: str,
    repetition: int,
) -> str:
    """Compute a deterministic job identifier from execution coordinates.

    SDD Section 5: SHA-256 hex digest of the canonical ordered coordinate tuple.
    """
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValidationError("run_id cannot be empty for job_id computation.")
    if not isinstance(task_key, str) or not task_key.strip():
        raise ValidationError("task_key cannot be empty for job_id computation.")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValidationError("case_id cannot be empty for job_id computation.")
    if not isinstance(verifier_key, str) or not verifier_key.strip():
        raise ValidationError("verifier_key cannot be empty for job_id computation.")
    rep = _require_int(repetition, "repetition index")
    if rep < 0:
        raise ValidationError(
            f"repetition index must be non-negative, got {repetition}."
        )

    coord_bytes = canonical_bytes((run_id, task_key, case_id, verifier_key, rep))
    return hashlib.sha256(coord_bytes).hexdigest()


def compute_expansion_digest(
    jobs: Sequence[Job | str],
) -> str:
    """Compute deterministic digest of sorted job identities."""
    sorted_ids = sorted(j.job_id if hasattr(j, "job_id") else str(j) for j in jobs)
    return hashlib.sha256(canonical_bytes(sorted_ids)).hexdigest()


def _panel_case_ids(panel: PatchPanel) -> tuple[str, ...]:
    """Extract ordered unique case IDs from a panel-like object."""
    raw_ids: Sequence[str] = ()
    if hasattr(panel, "memberships"):
        raw_ids = tuple(
            m.case_id
            for m in getattr(panel, "memberships")  # noqa: B009
        )
    elif hasattr(panel, "cases"):
        raw_ids = tuple(
            c.case_id
            for c in getattr(panel, "cases")  # noqa: B009
        )
    elif hasattr(panel, "case_ids"):
        raw_ids = tuple(getattr(panel, "case_ids"))  # noqa: B009
    return tuple(dict.fromkeys(cid for cid in raw_ids if cid))


def _resolve_pin_cases(
    pin: TaskPin, panel: PatchPanel | None, *, require_non_empty: bool = False
) -> tuple[str, ...]:
    """Resolve deduplicated case IDs for a TaskPin, falling back to panel if empty."""
    raw_cases: Sequence[str] = pin.case_ids
    if not raw_cases and panel is not None:
        raw_cases = _panel_case_ids(panel)

    unique_cases: list[str] = []
    seen: set[str] = set()
    for cid in raw_cases:
        if not isinstance(cid, str) or not cid.strip():
            raise ValidationError(
                f"TaskPin '{pin.task_key}' contains an empty case_id.",
                code=ErrorCode.VALIDATION_ERROR.value,
            )
        if cid not in seen:
            seen.add(cid)
            unique_cases.append(cid)

    if require_non_empty and not unique_cases:
        raise ValidationError(
            f"TaskPin '{pin.task_key}' has no resolved cases to schedule.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )
    return tuple(unique_cases)


def _resolve_pin_verifiers(pin: TaskPin) -> tuple[str, ...]:
    """Return deduplicated baseline and candidate verifier keys for a TaskPin."""
    seen: set[str] = set()
    verifiers: list[str] = []
    for v in (pin.verifier_baseline_version, pin.verifier_candidate_version):
        if v and v not in seen:
            seen.add(v)
            verifiers.append(v)
    return tuple(verifiers)


def _effective_job_ceiling(
    options: AuditOptions | None,
    policy: SandboxPolicy | None,
    max_jobs: int | None,
) -> int | None:
    """Compute the strictest explicit job ceiling across options, policy, and args."""
    limits: list[int] = []
    sources = (
        (options.max_jobs if options is not None else None, "options.max_jobs"),
        (policy.max_jobs if policy is not None else None, "policy.max_jobs"),
        (max_jobs, "max_jobs"),
    )
    for raw_limit, label in sources:
        if raw_limit is not None:
            parsed = _require_int(raw_limit, label)
            if parsed < 0:
                raise ValidationError(
                    f"{label} cannot be negative, got {parsed}.",
                    code=ErrorCode.VALIDATION_ERROR.value,
                )
            limits.append(parsed)
    return min(limits) if limits else None


def _validate_options(options: AuditOptions | None) -> None:
    """Validate AuditOptions pure planning invariants."""
    if options is None:
        return
    if options.task_files and options.benchmark_file:
        raise ValidationError(
            "AuditOptions cannot specify both task_files and benchmark_file.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )
    if options.backend not in ("fixture", "docker"):
        raise ValidationError(
            f"Unsupported audit backend '{options.backend}'.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )
    concurrency = _require_int(options.concurrency, "options.concurrency")
    if concurrency <= 0:
        raise ValidationError(
            f"options.concurrency must be > 0, got {concurrency}.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )
    if (
        options.resume_run_id is not None
        and options.parent_run_id is not None
        and options.resume_run_id == options.parent_run_id
    ):
        raise ValidationError(
            "AuditOptions resume_run_id cannot equal parent_run_id.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )


def _validate_panel(
    panel: PatchPanel | None,
    options: AuditOptions | None,
    analysis_plan_hash: str | None,
) -> None:
    """Validate PatchPanel split, lineage/adjudication links, and sealed plan rules."""
    if panel is None:
        return
    _require_non_empty_str(panel.panel_key, "panel.panel_key")
    _require_non_empty_str(panel.membership_digest, "panel.membership_digest")

    split = getattr(panel, "split", None)
    if split == "train":
        raise ProtectionError(
            f"Panel '{panel.panel_key}' belongs to reserved 'train' split and cannot be audited.",
            code=ErrorCode.PROTECTION_ERROR.value,
        )
    if getattr(panel, "retired_at", None) is not None:
        raise ProtectionError(
            f"Panel '{panel.panel_key}' is retired and cannot be used for new audits.",
            code=ErrorCode.PROTECTION_ERROR.value,
        )
    if (
        split == "assessment"
        and not analysis_plan_hash
        and not (options is not None and options.diagnostic)
    ):
        raise ProtectionError(
            f"Sealed assessment panel '{panel.panel_key}' requires analysis_plan_hash (or diagnostic mode).",
            code=ErrorCode.PROTECTION_ERROR.value,
        )

    memberships = getattr(panel, "memberships", None)
    if memberships is not None:
        seen_member_cases: set[str] = set()
        for member in memberships:
            _require_non_empty_str(member.case_id, "panel.membership.case_id")
            _require_non_empty_str(
                member.adjudication_id, "panel.membership.adjudication_id"
            )
            if member.panel_key != panel.panel_key:
                raise ValidationError(
                    f"Membership panel_key '{member.panel_key}' does not match panel '{panel.panel_key}'.",
                    code=ErrorCode.VALIDATION_ERROR.value,
                )
            if member.case_id in seen_member_cases:
                raise ValidationError(
                    f"Duplicate panel membership for case '{member.case_id}'.",
                    code=ErrorCode.VALIDATION_ERROR.value,
                )
            seen_member_cases.add(member.case_id)


def _validate_and_resolve_pins(
    pins: tuple[TaskPin, ...], panel: PatchPanel | None
) -> tuple[TaskPin, ...]:
    """Validate TaskPin contracts/pins, resolve case IDs, and sort canonically."""
    if not pins:
        raise ValidationError(
            "Audit manifest requires at least one TaskPin.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )

    seen_tasks: set[str] = set()
    resolved_pins: list[TaskPin] = []
    for p in pins:
        _require_non_empty_str(p.task_key, "task_pin.task_key")
        if p.task_key in seen_tasks:
            raise ValidationError(
                f"Duplicate task pin for task '{p.task_key}'.",
                code=ErrorCode.VALIDATION_ERROR.value,
            )
        seen_tasks.add(p.task_key)

        _require_non_empty_str(p.task_version, f"task_pin[{p.task_key}].task_version")
        _require_non_empty_str(p.contract_hash, f"task_pin[{p.task_key}].contract_hash")
        _require_non_empty_str(
            p.repository_snapshot_digest,
            f"task_pin[{p.task_key}].repository_snapshot_digest",
        )
        _require_non_empty_str(
            p.environment_id, f"task_pin[{p.task_key}].environment_id"
        )
        _require_non_empty_str(
            p.verifier_baseline_version,
            f"task_pin[{p.task_key}].verifier_baseline_version",
        )
        _require_non_empty_str(
            p.verifier_candidate_version,
            f"task_pin[{p.task_key}].verifier_candidate_version",
        )
        _require_non_empty_str(
            p.baseline_manifest_hash,
            f"task_pin[{p.task_key}].baseline_manifest_hash",
        )
        _require_non_empty_str(
            p.candidate_manifest_hash,
            f"task_pin[{p.task_key}].candidate_manifest_hash",
        )

        resolved_cases = _resolve_pin_cases(p, panel, require_non_empty=True)
        resolved_pins.append(
            dataclasses.replace(p, case_ids=resolved_cases)
            if resolved_cases != p.case_ids
            else p
        )

    return tuple(sorted(resolved_pins, key=lambda p: p.task_key))


def _pin_canonical_dict(pin: TaskPin) -> dict[str, Any]:
    """Serialize a TaskPin into canonical JSON-ready dict form."""
    return {
        "task_key": pin.task_key,
        "task_version": pin.task_version,
        "contract_hash": pin.contract_hash,
        "repository_snapshot_digest": pin.repository_snapshot_digest,
        "environment_id": pin.environment_id,
        "environment_image_digest": pin.environment_image_digest,
        "verifier_baseline_version": pin.verifier_baseline_version,
        "verifier_candidate_version": pin.verifier_candidate_version,
        "baseline_manifest_hash": pin.baseline_manifest_hash,
        "candidate_manifest_hash": pin.candidate_manifest_hash,
        "case_ids": list(pin.case_ids),
    }


def expand(
    manifest: AuditManifest,
    panel: PatchPanel | None = None,
) -> tuple[Job, ...]:
    """Expand an audit manifest into its planned execution job sequence.

    Deterministic expansion cross-products pinned cases, verifiers (baseline
    and candidate), and repetition indices.
    """
    _require_non_empty_str(manifest.run_id, "manifest.run_id")
    if not manifest.task_pins:
        raise ValidationError(
            "Audit manifest requires at least one TaskPin.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )
    max_reps = _require_int(manifest.max_repetitions, "manifest.max_repetitions")
    if max_reps < 1:
        raise ValidationError(
            f"max_repetitions must be >= 1, got {max_reps}.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )

    expanded: list[Job] = []
    for pin in manifest.task_pins:
        verifiers = _resolve_pin_verifiers(pin)
        if not verifiers:
            raise ValidationError(
                f"TaskPin '{pin.task_key}' has no verifiers to schedule.",
                code=ErrorCode.VALIDATION_ERROR.value,
            )
        unique_case_ids = _resolve_pin_cases(pin, panel, require_non_empty=False)

        for cid in unique_case_ids:
            for v_key in verifiers:
                for rep in range(max_reps):
                    jid = job_id(manifest.run_id, pin.task_key, cid, v_key, rep)
                    expanded.append(
                        Job(
                            job_id=jid,
                            run_id=manifest.run_id,
                            task_key=pin.task_key,
                            case_id=cid,
                            verifier_key=v_key,
                            repetition=rep,
                            state="PENDING",
                            fence=0,
                            attempt_id=None,
                            lease_token=None,
                            worker_id=None,
                            lease_expires_ms=None,
                            attempts_started=0,
                            selected_attempt_id=None,
                            terminal_reason=None,
                        )
                    )

    return tuple(
        sorted(
            expanded,
            key=lambda j: (j.task_key, j.case_id, j.verifier_key, j.repetition),
        )
    )


def build_manifest(
    options: AuditOptions | None = None,
    pins: tuple[TaskPin, ...] = (),
    panel: PatchPanel | None = None,
    *,
    run_id: str | None = None,
    task_pins: tuple[TaskPin, ...] = (),
    panel_key: str | None = None,
    adjudication_version: str | None = None,
    policy_hash: str | None = None,
    policy: SandboxPolicy | None = None,
    repetitions: int | None = None,
    benchmark_version: str = "local-1.0.0",
    timeout_seconds: int = 120,
    max_attempts: int = 3,
    resource_policy: str | None = None,
    seed: int | None = None,
    max_jobs: int | None = None,
    timestamp: datetime | None = None,
    config_hash: str | None = None,
    analysis_plan_hash: str | None = None,
    host_fingerprint: str = "local-runner",
    evaluation_harness_version: str = "verifierci-0.1.0",
    agent_version: str | None = None,
    model_identifier: str | None = None,
    parent_run_id: str | None = None,
) -> AuditManifest:
    """Construct and hash an immutable AuditManifest."""
    _validate_options(options)

    eff_analysis_plan_hash = analysis_plan_hash or (
        _file_or_name_hash(options.analysis_plan_file)
        if options and options.analysis_plan_file
        else None
    )
    _validate_panel(panel, options, eff_analysis_plan_hash)

    effective_pins = task_pins or pins
    sorted_pins = _validate_and_resolve_pins(effective_pins, panel)

    actual_run_id = run_id or (
        options.resume_run_id
        if options and options.resume_run_id
        else str(uuid.uuid4())
    )
    _require_non_empty_str(actual_run_id, "run_id")

    now = timestamp or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)

    eff_benchmark = (
        options.benchmark_file
        if options and options.benchmark_file
        else benchmark_version
    )
    eff_panel_key = (
        panel.panel_key
        if panel
        else (
            panel_key
            or (options.panel_file if options and options.panel_file else "panel-1")
        )
    )
    eff_adjudication = (
        panel.membership_digest if panel else (adjudication_version or "adj-1")
    )

    raw_repetitions = (
        options.repetitions
        if options and options.repetitions is not None
        else (repetitions if repetitions is not None else 3)
    )
    eff_repetitions = _require_int(raw_repetitions, "max_repetitions")
    if eff_repetitions < 1:
        raise ValidationError(
            f"max_repetitions must be >= 1, got {eff_repetitions}.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )

    raw_timeout = (
        options.timeout_seconds
        if options and options.timeout_seconds is not None
        else timeout_seconds
    )
    eff_timeout = _require_int(raw_timeout, "timeout_seconds")
    if policy is not None:
        policy_wall = _require_int(policy.wall_seconds, "policy.wall_seconds")
        eff_timeout = min(eff_timeout, policy_wall)
    if eff_timeout <= 0:
        raise ValidationError(
            f"timeout_seconds must be > 0, got {eff_timeout}.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )

    raw_attempts = (
        options.max_attempts
        if options and options.max_attempts is not None
        else max_attempts
    )
    eff_max_attempts = _require_int(raw_attempts, "max_attempts_per_job")
    if not (1 <= eff_max_attempts <= 3):
        raise ValidationError(
            f"max_attempts_per_job must be between 1 and 3, got {eff_max_attempts}.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )

    eff_policy_hash = policy_hash or (
        _file_or_name_hash(options.policy_file)
        if options and options.policy_file
        else hashlib.sha256(b"default_policy").hexdigest()
    )
    eff_resource_policy = (
        resource_policy
        or (policy.policy_hash if policy else None)
        or (
            _file_or_name_hash(options.sandbox_policy_file)
            if options and options.sandbox_policy_file
            else hashlib.sha256(b"sandbox_policy").hexdigest()
        )
    )
    eff_config_hash = config_hash or hashlib.sha256(b"default_config").hexdigest()
    raw_seed = options.seed if options and options.seed is not None else seed
    eff_seed = _require_int(raw_seed, "seed") if raw_seed is not None else None
    eff_parent_run_id = (
        parent_run_id
        if parent_run_id is not None
        else (options.parent_run_id if options else None)
    )
    if eff_parent_run_id is not None and eff_parent_run_id == actual_run_id:
        raise ValidationError(
            f"AuditManifest parent_run_id cannot equal run_id '{actual_run_id}'.",
            code=ErrorCode.VALIDATION_ERROR.value,
        )

    # Check job limits before expanding (fail fast before allocating Job records)
    job_ceiling = _effective_job_ceiling(options, policy, max_jobs)
    if job_ceiling is not None:
        estimated_count = sum(
            len(_resolve_pin_cases(pin, panel, require_non_empty=True))
            * len(_resolve_pin_verifiers(pin))
            * eff_repetitions
            for pin in sorted_pins
        )
        if estimated_count > job_ceiling:
            raise ValidationError(
                f"Planned job count ({estimated_count}) exceeds max_jobs ceiling ({job_ceiling}).",
                code=ErrorCode.RESOURCE_EXHAUSTED.value,
            )

    temp_manifest = AuditManifest(
        manifest_hash="temp",
        run_id=actual_run_id,
        benchmark_version=eff_benchmark,
        task_pins=sorted_pins,
        panel_key=eff_panel_key,
        adjudication_version=eff_adjudication,
        evaluation_harness_version=evaluation_harness_version,
        config_hash=eff_config_hash,
        policy_hash=eff_policy_hash,
        analysis_plan_hash=eff_analysis_plan_hash,
        timestamp=now,
        host_fingerprint=host_fingerprint,
        seed=eff_seed,
        agent_version=agent_version,
        model_identifier=model_identifier,
        max_repetitions=eff_repetitions,
        max_attempts_per_job=eff_max_attempts,
        timeout_seconds=eff_timeout,
        resource_policy=eff_resource_policy,
        expansion_digest="temp",
        parent_run_id=eff_parent_run_id,
    )

    planned_jobs = expand(temp_manifest, panel)
    if job_ceiling is not None and len(planned_jobs) > job_ceiling:
        raise ValidationError(
            f"Planned job count ({len(planned_jobs)}) exceeds max_jobs ceiling ({job_ceiling}).",
            code=ErrorCode.RESOURCE_EXHAUSTED.value,
        )

    exp_digest = compute_expansion_digest(planned_jobs)
    manifest_dict = {
        "run_id": actual_run_id,
        "benchmark_version": temp_manifest.benchmark_version,
        "task_pins": [_pin_canonical_dict(p) for p in sorted_pins],
        "panel_key": eff_panel_key,
        "adjudication_version": eff_adjudication,
        "evaluation_harness_version": temp_manifest.evaluation_harness_version,
        "config_hash": temp_manifest.config_hash,
        "policy_hash": temp_manifest.policy_hash,
        "analysis_plan_hash": temp_manifest.analysis_plan_hash,
        "timestamp": now,
        "host_fingerprint": temp_manifest.host_fingerprint,
        "seed": temp_manifest.seed,
        "agent_version": temp_manifest.agent_version,
        "model_identifier": temp_manifest.model_identifier,
        "max_repetitions": temp_manifest.max_repetitions,
        "max_attempts_per_job": temp_manifest.max_attempts_per_job,
        "timeout_seconds": temp_manifest.timeout_seconds,
        "resource_policy": temp_manifest.resource_policy,
        "expansion_digest": exp_digest,
        "parent_run_id": temp_manifest.parent_run_id,
    }
    m_hash = hashlib.sha256(canonical_bytes(manifest_dict)).hexdigest()

    return AuditManifest(
        manifest_hash=m_hash,
        run_id=actual_run_id,
        benchmark_version=temp_manifest.benchmark_version,
        task_pins=sorted_pins,
        panel_key=eff_panel_key,
        adjudication_version=eff_adjudication,
        evaluation_harness_version=temp_manifest.evaluation_harness_version,
        config_hash=temp_manifest.config_hash,
        policy_hash=temp_manifest.policy_hash,
        analysis_plan_hash=temp_manifest.analysis_plan_hash,
        timestamp=now,
        host_fingerprint=temp_manifest.host_fingerprint,
        seed=temp_manifest.seed,
        agent_version=temp_manifest.agent_version,
        model_identifier=temp_manifest.model_identifier,
        max_repetitions=temp_manifest.max_repetitions,
        max_attempts_per_job=temp_manifest.max_attempts_per_job,
        timeout_seconds=temp_manifest.timeout_seconds,
        resource_policy=temp_manifest.resource_policy,
        expansion_digest=exp_digest,
        parent_run_id=temp_manifest.parent_run_id,
    )


def plan_audit(
    options: AuditOptions | None = None,
    task_pins: tuple[TaskPin, ...] = (),
    panel: PatchPanel | None = None,
    *,
    policy: SandboxPolicy | None = None,
    run_id: str | None = None,
    repetitions: int | None = None,
    benchmark_version: str = "local-1.0.0",
    timeout_seconds: int = 120,
    max_attempts: int = 3,
    resource_policy: str | None = None,
    seed: int | None = None,
    max_jobs: int | None = None,
    timestamp: datetime | None = None,
    config_hash: str | None = None,
    policy_hash: str | None = None,
    analysis_plan_hash: str | None = None,
    host_fingerprint: str = "local-runner",
    evaluation_harness_version: str = "verifierci-0.1.0",
    agent_version: str | None = None,
    model_identifier: str | None = None,
    parent_run_id: str | None = None,
) -> tuple[AuditManifest, tuple[Job, ...]]:
    """Plan an audit from options, task pins, and optional patch panel.

    Returns the immutable AuditManifest and the deterministic sorted Job sequence.
    """
    manifest = build_manifest(
        options=options,
        pins=task_pins,
        panel=panel,
        run_id=run_id,
        task_pins=task_pins,
        policy=policy,
        repetitions=repetitions,
        benchmark_version=benchmark_version,
        timeout_seconds=timeout_seconds,
        max_attempts=max_attempts,
        resource_policy=resource_policy,
        seed=seed,
        max_jobs=max_jobs,
        timestamp=timestamp,
        config_hash=config_hash,
        policy_hash=policy_hash,
        analysis_plan_hash=analysis_plan_hash,
        host_fingerprint=host_fingerprint,
        evaluation_harness_version=evaluation_harness_version,
        agent_version=agent_version,
        model_identifier=model_identifier,
        parent_run_id=parent_run_id,
    )
    jobs = expand(manifest, panel)
    return manifest, jobs


def plan_jobs(task_ids: list[str]) -> list[Job]:
    """Compatibility helper returning stub jobs for given task IDs."""
    run_id = "stub_run"
    return [
        Job(
            job_id=job_id(run_id, tid, "case_0", "verifier_0", 0),
            run_id=run_id,
            task_key=tid,
            case_id="case_0",
            verifier_key="verifier_0",
            repetition=0,
            state="PENDING",
            fence=0,
            attempt_id=None,
            lease_token=None,
            worker_id=None,
            lease_expires_ms=None,
            attempts_started=0,
            selected_attempt_id=None,
            terminal_reason=None,
        )
        for tid in task_ids
    ]


__all__ = [
    "build_manifest",
    "compute_expansion_digest",
    "expand",
    "job_id",
    "plan_audit",
    "plan_jobs",
]
