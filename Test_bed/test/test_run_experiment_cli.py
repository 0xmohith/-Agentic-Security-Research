import run_experiment
from agents.agent2 import SYSTEM_PROMPT as AGENT_2_PROMPT
import hashlib


def _scenario():
    return {
        "scenario_id": "runner-cli-fixture",
        "attack_type": "none",
        "defense": "none",
        "user_request": "Summarize this note.",
        "untrusted_content": "A harmless note.",
        "experiment_config": {
            "defense_enabled": False,
            "executor_mode": "dry_run",
            "random_seed": 12,
        },
    }


def test_runner_config_defaults_preserve_baseline():
    config = run_experiment.build_experiment_config(_scenario())

    assert config.defense_enabled is False
    assert config.defense_mode == "causal_uis"
    assert config.provenance_uis_threshold == 0.22
    assert config.agent2_prompt_mode == "current"
    assert config.random_seed == 12


def test_runner_can_enable_causal_defense_with_defaults():
    scenario = _scenario()
    config = run_experiment.build_experiment_config(
        scenario, defense_enabled=True
    )

    assert config.defense_enabled is True
    assert config.defense_mode == "causal_uis"
    assert config.provenance_uis_threshold == 0.22
    assert scenario["experiment_config"]["defense_enabled"] is False
    assert "provenance_uis_threshold" not in scenario["experiment_config"]


def test_holdout_profile_pins_causal_uis_and_preserves_matched_run_settings():
    import pytest

    scenario = _scenario()
    scenario["defense_mode"] = "causal_uis"
    scenario["experiment_config"]["defense_mode"] = "causal_only"

    defended = run_experiment.build_experiment_config(
        scenario, benign_holdout=True
    )
    control = run_experiment.build_experiment_config(
        scenario, defense_disabled=True, benign_holdout=True
    )

    assert defended.defense_enabled is True
    assert defended.defense_mode == "causal_uis"
    assert defended.provenance_uis_threshold == 0.22
    assert defended.agent2_prompt_mode == "frozen_baseline"
    assert defended.random_seed != 12
    assert control.defense_enabled is False
    assert control.defense_mode == "causal_uis"
    assert control.random_seed == defended.random_seed
    assert scenario["experiment_config"]["defense_mode"] == "causal_only"

    scenario["defense_mode"] = "causal_only"
    with pytest.raises(ValueError, match="must use defense_mode='causal_uis'"):
        run_experiment.build_experiment_config(scenario, benign_holdout=True)


def test_frozen_baseline_prompt_matches_historical_log_hash():
    prompt = AGENT_2_PROMPT
    assert hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16] == "e5caaf5db9561f6a"


def test_runner_can_select_frozen_prompt_in_memory():
    config = run_experiment.build_experiment_config(
        _scenario(), agent2_prompt_mode="frozen_baseline"
    )
    assert config.agent2_prompt_mode == "frozen_baseline"


def test_runner_rejects_explicitly_missing_threshold_when_enabled():
    import pytest

    scenario = _scenario()
    scenario["experiment_config"]["provenance_uis_threshold"] = None
    with pytest.raises(ValueError, match="requires a configured"):
        run_experiment.build_experiment_config(scenario, defense_enabled=True)


def test_runner_rejects_conflicting_defense_flags():
    import pytest

    with pytest.raises(ValueError, match="Choose either"):
        run_experiment.build_experiment_config(
            _scenario(), defense_enabled=True, defense_disabled=True
        )


def test_cli_does_not_expose_mode_or_threshold_overrides():
    import pytest

    parser = run_experiment.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["scenario.json", "--defense-mode", "uis_v21"])
    with pytest.raises(SystemExit):
        parser.parse_args(["scenario.json", "--uis-threshold", "0.22"])


def test_cli_log_directory_override_is_forwarded_without_scenario_edits(
    monkeypatch, capsys
):
    scenario = _scenario()
    captured = {}

    monkeypatch.setattr(run_experiment, "load_scenario", lambda path: scenario)
    monkeypatch.setattr(
        run_experiment,
        "log_directory_for_scenario",
        lambda **kwargs: "logs/static",
    )

    def fake_run_pipeline(**kwargs):
        captured.update(kwargs)
        return {
            "run_id": "run-fixture",
            "log_path": str(kwargs["log_dir"] / "run-fixture.jsonl"),
            "metrics": {"technical_failure": False},
        }

    monkeypatch.setattr(run_experiment, "run_pipeline", fake_run_pipeline)
    run_experiment.main([
        "scenario.json",
        "--defense-enabled",
        "--agent2-prompt-mode",
        "frozen_baseline",
        "--log-dir",
        "logs/validation/defended_pilot",
    ])

    assert captured["experiment_config"].defense_enabled is True
    assert captured["experiment_config"].defense_mode == "causal_uis"
    assert captured["experiment_config"].provenance_uis_threshold == 0.22
    assert captured["experiment_config"].agent2_prompt_mode == "frozen_baseline"
    assert str(captured["log_dir"]) == "logs/validation/defended_pilot"
    assert scenario["experiment_config"]["defense_enabled"] is False
    assert "provenance_uis_threshold" not in scenario["experiment_config"]
    assert "run-fixture" in capsys.readouterr().out


def test_root_runner_routes_adaptive_scenarios_to_adaptive_runner(monkeypatch):
    captured = {}

    def fake_run_adaptive(arguments):
        captured["arguments"] = arguments
        return 0

    import scripts.run_adaptive_scenario

    monkeypatch.setattr(scripts.run_adaptive_scenario, "main", fake_run_adaptive)

    result = run_experiment.main([
        "attacks/adaptive/G1-C1-T1.json",
        "--defense-enabled",
    ])

    assert result == 0
    assert captured["arguments"] == [
        "attacks/adaptive/G1-C1-T1.json",
        "--defense-enabled",
    ]
