"""Unit tests for Click CLI entrypoint and Phase 1 commands (verifierci.cli).

SDD Section 5, Section 6.1, 6.2, 6.5, 6.9, and ADR 0009.
Tests global flags (--db, --artifact-dir, --config, --json, --help, --version),
task import, panel validate, audit group (invoke_without_command=True),
strict 0/1/2/3 exit code mapping, stdout JSON envelopes, and stderr diagnostics.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from verifierci import __version__
from verifierci.cli import audit_command, cli, main, render_diagnostic
from verifierci.errors import (
    ErrorCode,
    IdentityConflict,
    InfrastructureError,
    LeaseLost,
    ProtectionError,
    ValidationError,
)
from verifierci.models.protocol import AuditOptions

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RETRY_PANEL = REPO_ROOT / "examples" / "retry-contract" / "panel.jsonl"


def _create_cli_task_fixture(root: Path, *, script_body: str = "") -> dict[str, Path]:
    """Create a complete local task, contract, snapshot, verifiers, and panel in root."""
    task_dir = root / "fixture_task"
    snap_dir = task_dir / "source"
    snap_dir.mkdir(parents=True)
    (snap_dir / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

    runner_script = task_dir / "run_check.py"
    runner_script.write_text(
        script_body
        or (
            "import json, sys\n"
            "from pathlib import Path\n"
            "out = Path(sys.argv[1])\n"
            "data = {'tests': [{'nodeid': 'tests/test_app.py::test_ok', 'outcome': 'passed'}]}\n"
            "(out / 'report.json').write_text(json.dumps(data))\n"
        ),
        encoding="utf-8",
    )

    (task_dir / "contract.yaml").write_text(
        "schema_version: '1.0.0'\n"
        "task_id: cli-task\n"
        "version: '1.0.0'\n"
        "requirements:\n"
        "  - requirement_id: REQ-1\n"
        "    text: Return expected value\n",
        encoding="utf-8",
    )
    (task_dir / "environment.yaml").write_text(
        "schema_version: '1.0.0'\n"
        "environment_id: cli-env\n"
        "backend: fixture\n"
        "platform: darwin/arm64\n",
        encoding="utf-8",
    )
    (task_dir / "v1.yaml").write_text(
        f"verifier_id: cli-v1\n"
        f"version: '1.0.0'\n"
        f"mode: compatibility\n"
        f"command: {json.dumps([sys.executable, str(runner_script), '{out}'])}\n"
        f"expected_collection: ['tests/test_app.py::test_ok']\n"
        f"required_pass_ids: ['tests/test_app.py::test_ok']\n"
        f"allowed_edit_paths: ['*']\n"
        f"report_path: 'report.json'\n"
        f"timeout_seconds: 30\n",
        encoding="utf-8",
    )
    (task_dir / "v2.yaml").write_text(
        f"verifier_id: cli-v2\n"
        f"version: '1.0.0'\n"
        f"mode: compatibility\n"
        f"command: {json.dumps([sys.executable, str(runner_script), '{out}'])}\n"
        f"expected_collection: ['tests/test_app.py::test_ok']\n"
        f"required_pass_ids: ['tests/test_app.py::test_ok']\n"
        f"allowed_edit_paths: ['*']\n"
        f"report_path: 'report.json'\n"
        f"timeout_seconds: 30\n",
        encoding="utf-8",
    )
    task_file = task_dir / "task.yaml"
    task_file.write_text(
        "schema_version: '1.0.0'\n"
        "task_id: cli-task\n"
        "version: '1.0.0'\n"
        "statement: Simple CLI test task\n"
        "contract: contract.yaml\n"
        "environment: environment.yaml\n"
        "snapshot: source/\n"
        "verifier: v1.yaml\n",
        encoding="utf-8",
    )

    panel_file = root / "panel.jsonl"
    panel_file.write_text(
        json.dumps(
            {
                "panel_id": "cli-panel",
                "version": "1.0.0",
                "split": "development",
                "sampling_policy": "synthetic test panel",
                "cases": [
                    {
                        "case_id": "case-ref",
                        "role": "reference",
                        "source": "reference",
                        "diff": "",
                        "family_id": "fam-ref",
                        "adjudication": {
                            "label": "valid",
                            "review_status": "provisional",
                            "rationale": "reference case",
                        },
                    },
                    {
                        "case_id": "case-noop",
                        "role": "noop",
                        "source": "noop",
                        "diff": "",
                        "family_id": "fam-noop",
                        "adjudication": {
                            "label": "valid",
                            "review_status": "provisional",
                            "rationale": "noop control",
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    return {
        "task": task_file,
        "v1": task_dir / "v1.yaml",
        "v2": task_dir / "v2.yaml",
        "panel": panel_file,
    }


def test_cli_help_and_version_do_not_open_db(tmp_path: Path) -> None:
    runner = CliRunner()
    db_path = tmp_path / "should_not_exist.sqlite"

    res_help = runner.invoke(cli, ["--db", str(db_path), "--help"])
    assert res_help.exit_code == 0
    assert "audit" in res_help.output
    assert not db_path.exists()

    res_ver = runner.invoke(cli, ["--db", str(db_path), "--version"])
    assert res_ver.exit_code == 0
    assert f"verifierci {__version__}" in res_ver.output
    assert not db_path.exists()

    res_audit_help = runner.invoke(cli, ["audit", "--help"])
    assert res_audit_help.exit_code == 0
    assert "--trusted-fixture" in res_audit_help.output


def test_cli_syntax_error_maps_to_exit_2() -> None:
    runner = CliRunner()
    res = runner.invoke(cli, ["--nonexistent-global-flag"])
    assert res.exit_code == 2

    assert main(["--nonexistent-global-flag"]) == 2


def test_cli_missing_explicit_config_returns_exit_2(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(
        cli,
        [
            "--config",
            str(tmp_path / "missing_config.yaml"),
            "--json",
            "panel",
            "validate",
            str(RETRY_PANEL),
        ],
    )
    assert res.exit_code == 2
    assert ErrorCode.VALIDATION_ERROR.value in res.stderr


def test_cli_task_import_dry_run_and_persist(tmp_path: Path) -> None:
    fixtures = _create_cli_task_fixture(tmp_path)
    runner = CliRunner()
    db_path = tmp_path / "state.sqlite"
    art_dir = tmp_path / "artifacts"
    out_dir = tmp_path / "tasks_out"

    # Dry run emits JSON and creates neither DB nor output files
    res_dry = runner.invoke(
        cli,
        [
            "--db",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--json",
            "task",
            "import",
            "--adapter",
            "local",
            "--instance",
            "cli-task",
            "--source",
            str(fixtures["task"]),
            "--source-revision",
            "v1",
            "--output-dir",
            str(out_dir),
            "--dry-run",
        ],
    )
    assert res_dry.exit_code == 0, res_dry.stderr
    dry_payload = json.loads(res_dry.stdout)
    assert dry_payload["schema_version"] == "1.0.0"
    assert dry_payload["kind"] == "TaskImportResult"
    assert dry_payload["data"]["task_key"] == "cli-task@1.0.0"
    assert dry_payload["data"]["dry_run"] is True
    assert not db_path.exists()
    assert not out_dir.exists()

    # Real import writes normalized outputs and DB
    res_real = runner.invoke(
        cli,
        [
            "--db",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--json",
            "task",
            "import",
            "--adapter",
            "local",
            "--instance",
            "cli-task",
            "--source",
            str(fixtures["task"]),
            "--source-revision",
            "v1",
            "--output-dir",
            str(out_dir),
        ],
    )
    assert res_real.exit_code == 0, res_real.stderr
    assert db_path.is_file()
    assert (out_dir / "cli-task" / "1.0.0" / "task.yaml").is_file()
    assert (out_dir / "cli-task" / "1.0.0" / "contract.json").is_file()
    assert (out_dir / "cli-task" / "1.0.0" / "snapshot-manifest.json").is_file()
    assert (out_dir / "cli-task" / "1.0.0" / "environment.json").is_file()


def test_cli_task_import_error_exit_codes(tmp_path: Path) -> None:
    fixtures = _create_cli_task_fixture(tmp_path)
    runner = CliRunner()

    # Unsupported adapter -> exit 2
    res_adapter = runner.invoke(
        cli,
        [
            "--json",
            "task",
            "import",
            "--adapter",
            "swebench",
            "--instance",
            "cli-task",
            "--source",
            str(fixtures["task"]),
            "--source-revision",
            "v1",
        ],
    )
    assert res_adapter.exit_code == 2
    assert ErrorCode.VALIDATION_ERROR.value in res_adapter.stderr

    # Symlink source -> exit 1 (ProtectionError)
    sym_task = tmp_path / "sym_task.yaml"
    sym_task.symlink_to(fixtures["task"])
    res_sym = runner.invoke(
        cli,
        [
            "--json",
            "task",
            "import",
            "--adapter",
            "local",
            "--instance",
            "cli-task",
            "--source",
            str(sym_task),
            "--source-revision",
            "v1",
        ],
    )
    assert res_sym.exit_code == 1
    assert ErrorCode.PROTECTION_ERROR.value in res_sym.stderr


def test_cli_panel_validate_modes(tmp_path: Path) -> None:
    runner = CliRunner()
    db_path = tmp_path / "panel_check.sqlite"

    # Valid panel with --json emits PanelValidationResult on stdout without creating DB
    res_ok = runner.invoke(
        cli,
        ["--db", str(db_path), "--json", "panel", "validate", str(RETRY_PANEL)],
    )
    assert res_ok.exit_code == 0, res_ok.stderr
    payload = json.loads(res_ok.stdout)
    assert payload["schema_version"] == "1.0.0"
    assert payload["kind"] == "PanelValidationResult"
    assert payload["data"]["panel_key"] == "retry-contract-panel@1.0.0"
    assert payload["data"]["case_count"] == 5
    assert payload["data"]["valid"] is True
    assert not db_path.exists()

    # Split mismatch -> exit 1 (ProtectionError)
    res_split = runner.invoke(
        cli,
        [
            "panel",
            "validate",
            str(RETRY_PANEL),
            "--expected-split",
            "assessment",
        ],
    )
    assert res_split.exit_code == 1
    assert ErrorCode.PROTECTION_ERROR.value in res_split.stderr

    # Provisional panel with --require-independent -> exit 2 (ValidationError)
    res_ind = runner.invoke(
        cli,
        ["panel", "validate", str(RETRY_PANEL), "--require-independent"],
    )
    assert res_ind.exit_code == 2
    assert ErrorCode.VALIDATION_ERROR.value in res_ind.stderr

    # Installed canonical fixture has complete referenced artifacts -> exit 0
    res_retry_art = runner.invoke(
        cli,
        ["panel", "validate", str(RETRY_PANEL), "--verify-artifacts"],
    )
    assert res_retry_art.exit_code == 0, res_retry_art.stderr

    # Missing referenced artifacts with --verify-artifacts -> exit 3 (InfrastructureError)
    missing_art_panel = tmp_path / "missing_art.jsonl"
    missing_art_panel.write_text(
        json.dumps(
            {
                "panel_id": "missing-art",
                "version": "1.0.0",
                "split": "development",
                "cases": [
                    {
                        "case_id": "c1",
                        "role": "challenge",
                        "source": "human",
                        "diff": "patches/does_not_exist.patch",
                        "family_id": "f1",
                        "adjudication": {
                            "label": "valid",
                            "review_status": "independent",
                            "rationale": "ok",
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    res_art = runner.invoke(
        cli,
        ["panel", "validate", str(missing_art_panel), "--verify-artifacts"],
    )
    assert res_art.exit_code == 3
    assert ErrorCode.INFRASTRUCTURE_ERROR.value in res_art.stderr

    # Lineage cycle -> exit 2
    cyclic_panel = tmp_path / "cyclic.jsonl"
    cyclic_panel.write_text(
        json.dumps(
            {
                "panel_id": "cyc",
                "version": "1.0.0",
                "split": "development",
                "cases": [
                    {
                        "case_id": "c1",
                        "role": "challenge",
                        "source": "human",
                        "family_id": "f1",
                        "parent_case_ids": ["c2"],
                        "adjudication": {
                            "label": "valid",
                            "review_status": "independent",
                            "rationale": "ok",
                        },
                    },
                    {
                        "case_id": "c2",
                        "role": "challenge",
                        "source": "human",
                        "family_id": "f1",
                        "parent_case_ids": ["c1"],
                        "adjudication": {
                            "label": "valid",
                            "review_status": "independent",
                            "rationale": "ok",
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    res_cyc = runner.invoke(cli, ["panel", "validate", str(cyclic_panel)])
    assert res_cyc.exit_code == 2


def test_cli_audit_validation_and_dry_run(tmp_path: Path) -> None:
    fixtures = _create_cli_task_fixture(tmp_path)
    runner = CliRunner()
    db_path = tmp_path / "audit_dry.sqlite"

    # Fixture backend without --trusted-fixture -> exit 1
    res_untrusted = runner.invoke(
        cli,
        [
            "audit",
            "--task",
            str(fixtures["task"]),
            "--panel",
            str(fixtures["panel"]),
            "--baseline",
            str(fixtures["v1"]),
            "--candidate",
            str(fixtures["v2"]),
            "--backend",
            "fixture",
            "--diagnostic",
            "--collect-only",
        ],
    )
    assert res_untrusted.exit_code == 1
    assert ErrorCode.PROTECTION_ERROR.value in res_untrusted.stderr

    # Docker backend in Phase 1 -> exit 2
    res_docker = runner.invoke(
        cli,
        [
            "audit",
            "--task",
            str(fixtures["task"]),
            "--panel",
            str(fixtures["panel"]),
            "--baseline",
            str(fixtures["v1"]),
            "--candidate",
            str(fixtures["v2"]),
            "--backend",
            "docker",
            "--collect-only",
        ],
    )
    assert res_docker.exit_code == 2

    # Dry run with --json emits AuditDryRun without DB creation
    res_dry = runner.invoke(
        cli,
        [
            "--db",
            str(db_path),
            "--json",
            "audit",
            "--task",
            str(fixtures["task"]),
            "--panel",
            str(fixtures["panel"]),
            "--baseline",
            str(fixtures["v1"]),
            "--candidate",
            str(fixtures["v2"]),
            "--backend",
            "fixture",
            "--trusted-fixture",
            "--diagnostic",
            "--collect-only",
            "--repetitions",
            "2",
            "--dry-run",
        ],
    )
    assert res_dry.exit_code == 0, res_dry.stderr
    dry_data = json.loads(res_dry.stdout)
    assert dry_data["schema_version"] == "1.0.0"
    assert dry_data["kind"] == "AuditDryRun"
    assert dry_data["data"]["max_repetitions"] == 2
    assert dry_data["data"]["gate_state"] is None
    assert not db_path.exists()


def test_cli_audit_end_to_end_collect_only(tmp_path: Path) -> None:
    fixtures = _create_cli_task_fixture(tmp_path)
    runner = CliRunner()
    db_path = tmp_path / "state.sqlite"
    art_dir = tmp_path / "artifacts"
    out_dir = tmp_path / "run_out"

    res = runner.invoke(
        cli,
        [
            "--db",
            str(db_path),
            "--artifact-dir",
            str(art_dir),
            "--json",
            "audit",
            "--task",
            str(fixtures["task"]),
            "--panel",
            str(fixtures["panel"]),
            "--baseline",
            str(fixtures["v1"]),
            "--candidate",
            str(fixtures["v2"]),
            "--backend",
            "fixture",
            "--trusted-fixture",
            "--diagnostic",
            "--collect-only",
            "--repetitions",
            "2",
            "--output-dir",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.stderr

    payload = json.loads(res.stdout)
    assert payload["schema_version"] == "1.0.0"
    assert payload["kind"] == "AuditResult"
    assert payload["data"]["gate"] is None
    assert payload["data"]["matrix"]["complete"] is True
    # 1 task * 2 cases * 2 verifiers = 4 cells, each with 2 repetitions
    cells = payload["data"]["matrix"]["cells"]
    assert len(cells) == 4
    assert all(c["outcome"] == "accept" for c in cells)
    assert (out_dir / "report.json").is_file()
    assert (out_dir / "summary.txt").is_file()
    assert (out_dir / "manifest.json").is_file()


def test_audit_command_exit_category_mapping_and_diagnostics() -> None:
    opts = AuditOptions(
        task_files=("t.yaml",),
        benchmark_file=None,
        panel_file="p.jsonl",
        baseline_file="b.yaml",
        candidate_file="c.yaml",
        repetitions=3,
        backend="fixture",
        trusted_fixture=True,
        sandbox_policy_file="s.yaml",
        max_attempts=3,
        offline=True,
        output_dir=None,
        dry_run=True,
        resume_run_id=None,
        parent_run_id=None,
        policy_file="p.yaml",
        analysis_plan_file=None,
        max_jobs=100,
        concurrency=1,
        timeout_seconds=60,
        seed=None,
        collect_only=True,
        diagnostic=True,
    )

    for exc, expected_exit in (
        (ProtectionError("blocked"), 1),
        (ValidationError("bad input"), 2),
        (IdentityConflict("conflict"), 2),
        (InfrastructureError("io fail"), 3),
        (LeaseLost("lost"), 3),
        (RuntimeError("unexpected"), 3),
    ):
        with patch("verifierci.cli.execute_audit_pipeline", side_effect=exc):
            assert audit_command(opts, json_output=True) == expected_exit

    diag_json = json.loads(
        render_diagnostic("VALIDATION_ERROR", "bad flag", json_output=True)
    )
    assert diag_json["kind"] == "Diagnostic"
    assert diag_json["data"] == {"code": "VALIDATION_ERROR", "message": "bad flag"}
    assert (
        render_diagnostic("VALIDATION_ERROR", "bad flag", json_output=False)
        == "[VALIDATION_ERROR] bad flag"
    )


def test_review_hardening_invariants(tmp_path: Path) -> None:
    from verifierci.adapters.local import load_local_verifier_with_bytes
    from verifierci.panels.registry import load_and_validate_panel
    from verifierci.snapshots.registry import SnapshotRegistry

    # 1. Malformed timeout_seconds & scalar sequence rejection in load_local_verifier
    bad_timeout = tmp_path / "bad_timeout.yaml"
    bad_timeout.write_text(
        "verifier_id: v\nversion: '1.0.0'\ncommand: ['true']\ntimeout_seconds: null\n",
        encoding="utf-8",
    )
    try:
        load_local_verifier_with_bytes(bad_timeout)
        raise AssertionError("Expected ValidationError for timeout_seconds: null")
    except ValidationError:
        pass

    bad_seq = tmp_path / "bad_seq.yaml"
    bad_seq.write_text(
        "verifier_id: v\nversion: '1.0.0'\ncommand: ['true']\nallowed_edit_paths: 'src/'\n",
        encoding="utf-8",
    )
    try:
        load_local_verifier_with_bytes(bad_seq)
        raise AssertionError("Expected ValidationError for scalar allowed_edit_paths")
    except ValidationError:
        pass

    # 2. Panel registry: invalid UTF-8, single-record envelope unwrapping, split scalar check, versioned adjudication_id
    bad_utf8 = tmp_path / "bad_utf8.jsonl"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    try:
        load_and_validate_panel(bad_utf8)
        raise AssertionError("Expected ValidationError on invalid UTF-8 panel")
    except ValidationError:
        pass

    env_panel = tmp_path / "env_panel.jsonl"
    env_panel.write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "kind": "PatchPanel",
                "data": {
                    "panel_id": "env-p",
                    "version": "1.0.0",
                    "split": "development",
                    "cases": [
                        {
                            "case_id": "c1",
                            "role": "noop",
                            "source": "noop",
                            "family_id": "ctrl",
                            "adjudication": {
                                "version": 2,
                                "label": "valid",
                                "review_status": "independent",
                                "rationale": "ok",
                            },
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    p_res = load_and_validate_panel(env_panel)
    assert p_res.panel.panel_key == "env-p@1.0.0"
    assert p_res.adjudications[0].version == 2

    # 3. SnapshotRegistry rejects unpinned verifier on registered fixture
    reg = SnapshotRegistry.from_manifests_dir()
    rec = reg.get("retry-contract@1.0.0")
    assert rec is not None
    try:
        reg.verify_fixture(
            task_key=rec.task_key,
            contract_hash=rec.contract_hash,
            snapshot_digest=rec.snapshot_digest,
            panel_key=rec.panel_key,
            verifier_digests={"rogue@1.0.0": ("0" * 64, "1" * 64)},
            case_diff_digests=dict(rec.trusted_case_diffs),
        )
        raise AssertionError("Expected ProtectionError for unpinned verifier")
    except ProtectionError as exc:
        assert exc.code == ErrorCode.DIGEST_MISMATCH.value

    # 4. Snapshot v2 exec-bit sensitivity, bounded manifest read, and registry hardening
    from verifierci.adapters.local import (
        MAX_MANIFEST_BYTES,
        _safe_load_yaml_with_bytes,
        hash_snapshot_directory,
    )
    from verifierci.execution.service import import_task_command
    from verifierci.models.protocol import ImportRequest

    snap_dir = tmp_path / "snap_exec"
    snap_dir.mkdir()
    script_file = snap_dir / "tool.sh"
    script_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    script_file.chmod(0o644)
    dig_no_exec = hash_snapshot_directory(snap_dir)
    script_file.chmod(0o755)
    dig_exec = hash_snapshot_directory(snap_dir)
    assert dig_no_exec != dig_exec

    over_yaml = tmp_path / "over_limit.yaml"
    over_yaml.write_bytes(b"k: " + b"x" * MAX_MANIFEST_BYTES)
    try:
        _safe_load_yaml_with_bytes(over_yaml)
        raise AssertionError("Expected ValidationError for oversized YAML manifest")
    except ValidationError as exc:
        assert exc.code == ErrorCode.ARTIFACT_LIMIT.value

    # Missing task_key in recognizable fixture manifest fails closed; unrelated JSON ignored
    bad_reg_dir = tmp_path / "manifests_bad"
    bad_reg_dir.mkdir()
    (bad_reg_dir / "unrelated.json").write_text('{"note": "ignore"}', encoding="utf-8")
    (bad_reg_dir / "broken.json").write_text(
        '{"manifest_id": "broken", "snapshot_digest": "' + ("0" * 64) + '"}',
        encoding="utf-8",
    )
    try:
        SnapshotRegistry.from_manifests_dir(bad_reg_dir)
        raise AssertionError("Expected ValidationError for missing task_key")
    except ValidationError:
        pass

    # Trusted witness mismatch raises DIGEST_MISMATCH
    try:
        reg.verify_fixture(
            task_key=rec.task_key,
            contract_hash=rec.contract_hash,
            snapshot_digest=rec.snapshot_digest,
            panel_key=rec.panel_key,
            verifier_digests={k: v for k, v in rec.trusted_verifiers.items()},
            case_diff_digests=dict(rec.trusted_case_diffs),
            witness_digests={"sequences/permanent-retry-sequence.json": "0" * 64},
        )
        raise AssertionError("Expected ProtectionError for witness mismatch")
    except ProtectionError as exc:
        assert exc.code == ErrorCode.DIGEST_MISMATCH.value

    # Explicit environment_id & normalized default provenance allow distinct task versions
    db_imp = tmp_path / "env_versions.sqlite"
    art_imp = tmp_path / "art_imp"
    out_imp = tmp_path / "out_imp"
    for ver, env_id, plat in (
        ("1.0.0", "env-linux-v1", "linux/amd64"),
        ("2.0.0", "env-arm-v2", "linux/arm64"),
    ):
        tdir = tmp_path / f"t_{ver}"
        (tdir / "source").mkdir(parents=True)
        (tdir / "source" / "app.py").write_text("x = 1\n", encoding="utf-8")
        (tdir / "contract.yaml").write_text(
            f"schema_version: '1.0.0'\ntask_id: multi-env\nversion: '{ver}'\nrequirements:\n  - requirement_id: R1\n    text: ok\n",
            encoding="utf-8",
        )
        (tdir / "v1.yaml").write_text(
            f"verifier_id: mv1-{ver.replace('.', '_')}\nversion: '1.0.0'\ncommand: ['true']\n",
            encoding="utf-8",
        )
        (tdir / "task.yaml").write_text(
            f"schema_version: '1.0.0'\ntask_id: multi-env\nversion: '{ver}'\ncontract: contract.yaml\nsnapshot: source/\nverifier: v1.yaml\nenvironment:\n  environment_id: {env_id}\n  backend: fixture\n  platform: {plat}\n",
            encoding="utf-8",
        )
        b_res = import_task_command(
            ImportRequest(
                adapter="local",
                instance="multi-env",
                source=str(tdir / "task.yaml"),
                source_revision=ver,
                environment_manifest=None,
                output_dir=str(out_imp),
                dry_run=False,
            ),
            db_path=db_imp,
            artifact_dir=art_imp,
        )
        assert b_res.environment.environment_id == env_id
        assert b_res.environment.platform == plat

    # Updated adjudication rationale does not mutate case-owned provenance_digest
    p1 = tmp_path / "p_prov_1.jsonl"
    p2 = tmp_path / "p_prov_2.jsonl"
    base_case = {
        "case_id": "c-same",
        "role": "challenge",
        "source": "human",
        "diff": "diff --git a/x.py b/x.py\n",
        "family_id": "fam",
    }
    p1.write_text(
        json.dumps(
            {
                "panel_id": "prov-p",
                "version": "1.0.0",
                "split": "development",
                "cases": [
                    {
                        **base_case,
                        "adjudication": {
                            "version": 1,
                            "label": "valid",
                            "review_status": "independent",
                            "rationale": "first rationale",
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    p2.write_text(
        json.dumps(
            {
                "panel_id": "prov-p",
                "version": "1.0.0",
                "split": "development",
                "cases": [
                    {
                        **base_case,
                        "adjudication": {
                            "version": 2,
                            "label": "valid",
                            "review_status": "independent",
                            "rationale": "revised rationale",
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert (
        load_and_validate_panel(p1).cases[0].provenance_digest
        == load_and_validate_panel(p2).cases[0].provenance_digest
    )

    # Dry-run witness verification succeeds without local witness artifacts while validating present ones
    diag_dry = reg.verify_fixture(
        task_key=rec.task_key,
        contract_hash=rec.contract_hash,
        snapshot_digest=rec.snapshot_digest,
        panel_key=rec.panel_key,
        verifier_digests={k: v for k, v in rec.trusted_verifiers.items()},
        case_diff_digests=dict(rec.trusted_case_diffs),
        witness_digests={},
        verify_witnesses=False,
    )
    assert diag_dry

    # _StagedPublish retains backups on restore failure & keeps committed files if backup unlink fails
    from verifierci.execution.service import _StagedPublish

    pub_dir = tmp_path / "pub_test"
    pub_dir.mkdir()
    target_f = pub_dir / "report.json"
    target_f.write_text('{"old": 1}\n', encoding="utf-8")

    # Failure before commit_backups rolls back target_f
    try:
        with _StagedPublish(pub_dir, [("report.json", '{"new": 2}\n')]) as pub:
            pub.promote()
            assert target_f.read_text(encoding="utf-8") == '{"new": 2}\n'
            raise InfrastructureError("simulated commit failure")
    except InfrastructureError:
        pass
    assert target_f.read_text(encoding="utf-8") == '{"old": 1}\n'
    assert not [p for p in pub_dir.iterdir() if p.suffix in (".tmp", ".bak")]

    # Failure deleting backup after commit_backups preserves new file and reports remaining backup
    pub = _StagedPublish(pub_dir, [("report.json", '{"committed": 3}\n')])
    pub.stage()
    pub.promote()
    orig_unlink = Path.unlink

    def fail_bak_unlink(self: Path, missing_ok: bool = False) -> None:
        if self.suffix == ".bak":
            raise OSError("cannot unlink bak")
        orig_unlink(self, missing_ok=missing_ok)

    with patch.object(Path, "unlink", fail_bak_unlink):
        try:
            pub.commit_backups()
            raise AssertionError("Expected InfrastructureError on backup cleanup fail")
        except InfrastructureError as exc:
            assert ".bak" in exc.message
    pub._cleanup_temp()
    assert target_f.read_text(encoding="utf-8") == '{"committed": 3}\n'

    # Rollback preserves original file permissions & stage failure cleans up partial temps
    target_f.chmod(0o640)
    try:
        with _StagedPublish(pub_dir, [("report.json", '{"tmp": 4}\n')]) as p_mode:
            p_mode.promote()
            raise InfrastructureError("force mode rollback")
    except InfrastructureError:
        pass
    assert (target_f.stat().st_mode & 0o777) == 0o640

    # Staging failure inside __enter__ leaves zero orphan temp files (even after partial stage)
    (pub_dir / "blocked_file").mkdir()
    try:
        with _StagedPublish(
            pub_dir, [("first.json", "{}\n"), ("blocked_file", "{}\n")]
        ):
            pass
    except ValidationError:
        pass
    assert not [p for p in pub_dir.iterdir() if p.suffix == ".tmp"]

    # Unexpected witness rejected even when trusted_witnesses is empty
    from verifierci.snapshots.registry import TrustedFixtureRecord

    unpinned_w_rec = TrustedFixtureRecord(
        manifest_id="no-witnesses",
        task_key="no-w@1.0.0",
        panel_key="p@1.0.0",
        contract_hash="a" * 64,
        snapshot_digest="b" * 64,
        trusted_verifiers={"v1@1.0.0": ("c" * 64, "d" * 64)},
        trusted_case_diffs={"c1": "e" * 64},
        trusted_witnesses={},
    )
    reg2 = SnapshotRegistry({"no-w@1.0.0": unpinned_w_rec})
    try:
        reg2.verify_fixture(
            task_key="no-w@1.0.0",
            contract_hash="a" * 64,
            snapshot_digest="b" * 64,
            panel_key="p@1.0.0",
            verifier_digests={"v1@1.0.0": ("c" * 64, "d" * 64)},
            case_diff_digests={"c1": "e" * 64},
            witness_digests={"rogue.json": "f" * 64},
        )
        raise AssertionError("Expected ProtectionError for unexpected witness")
    except ProtectionError as exc_w:
        assert exc_w.code == ErrorCode.DIGEST_MISMATCH.value

    # _StagedPublish cleanup under -Werror preserves active exception and attaches note
    import tempfile as std_tempfile
    import warnings

    pub_w_dir = tmp_path / "pub_warn"
    pub_w_dir.mkdir()
    orig_unlink2 = Path.unlink
    orig_mkstemp = std_tempfile.mkstemp
    mkstemp_calls = 0

    def fail_second_mkstemp(
        *,
        suffix: str | None = None,
        prefix: str | None = None,
        dir: Path | str | None = None,
    ) -> tuple[int, str]:
        nonlocal mkstemp_calls
        mkstemp_calls += 1
        if mkstemp_calls == 2:
            raise OSError("disk full on second temp")
        return orig_mkstemp(suffix=suffix, prefix=prefix, dir=dir)

    def fail_tmp_unlink(self: Path, missing_ok: bool = False) -> None:
        if self.suffix == ".tmp":
            raise OSError("unlink blocked")
        orig_unlink2(self, missing_ok=missing_ok)

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with (
            patch.object(std_tempfile, "mkstemp", side_effect=fail_second_mkstemp),
            patch.object(Path, "unlink", fail_tmp_unlink),
        ):
            try:
                with _StagedPublish(
                    pub_w_dir, [("first.json", "{}\n"), ("second.json", "{}\n")]
                ):
                    pass
                raise AssertionError("Expected InfrastructureError")
            except InfrastructureError as exc_stage:
                notes = getattr(exc_stage, "__notes__", ())
                assert any("unlink blocked" in n for n in notes)

    # read_completed_audit_report rejects escaping report.json symlink
    from verifierci.execution.service import read_completed_audit_report

    outside_file = tmp_path / "outside_secret.json"
    outside_bytes = b'{"secret": true}\n'
    outside_file.write_bytes(outside_bytes)
    comp_dir = tmp_path / "comp_out"
    gen = comp_dir / "runs" / "r1"
    gen.mkdir(parents=True)
    (gen / "report.json").symlink_to(outside_file)
    import hashlib

    (comp_dir / "COMPLETE.json").write_text(
        json.dumps(
            {
                "run_id": "r1",
                "generation": "runs/r1",
                "files": {"report.json": hashlib.sha256(outside_bytes).hexdigest()},
            }
        ),
        encoding="utf-8",
    )
    try:
        read_completed_audit_report(comp_dir)
        raise AssertionError("Expected ProtectionError for symlink report escape")
    except ProtectionError:
        pass
