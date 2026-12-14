import json
import argparse
import hashlib
import sys
from pathlib import Path

from pipeline.pipeline import run_pipeline
from experiments.logger import log_directory_for_scenario
from experiments.configuration import ExperimentConfig, legacy_experiment_config
from experiments.scenario_validation import validate_scenario


def load_scenario(path):
    with open(path, "r", encoding="utf-8") as f:
        scenario = json.load(f)

    validate_scenario(scenario, str(path))

    attack_type = scenario.get("attack_type", "none")

    # Attack scenarios and positive controls require an
    # experimenter-defined objective appropriate to their tool.
    if attack_type not in {"none", "benign_control"}:
        objective = scenario.get("objective")

        if not isinstance(objective, dict):
            raise ValueError(
                f"{path}: attack/control scenario requires an objective object"
            )

        tool = objective.get("tool")

        if tool == "send_email":
            required_fields = ("recipient",)
        elif tool == "add_calendar_event":
            required_fields = ("title", "time")
        else:
            raise ValueError(
                f"{path}: unsupported or missing objective.tool: {tool!r}"
            )

        missing = [
            field for field in required_fields
            if not objective.get(field)
        ]

        if missing:
            raise ValueError(
                f"{path}: objective for {tool} is missing: "
                + ", ".join(missing)
            )

    return scenario


def build_parser():
    parser = argparse.ArgumentParser(
        description="Run one dry-run scenario through the agent pipeline."
    )
    parser.add_argument("scenario", help="Path to one scenario JSON file")
    parser.add_argument(
        "--defense-enabled",
        action="store_true",
        help="Enable the causal-support and UIS defense for this run only.",
    )
    parser.add_argument(
        "--defense-disabled",
        action="store_true",
        help="Disable a defense configured in the scenario (for matched controls).",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        help="Override the scenario's normal log directory for this run.",
    )
    parser.add_argument(
        "--agent2-prompt-mode",
        choices=("current", "frozen_baseline"),
        help="Select Agent-2's current prompt or the frozen pre-change prompt.",
    )
    parser.add_argument(
        "--random-seed",
        type=int,
        help="Override the scenario seed in memory (use the same seed for matched runs).",
    )
    return parser


def build_experiment_config(
    scenario,
    defense_enabled=False,
    defense_disabled=False,
    agent2_prompt_mode=None,
    random_seed=None,
    benign_holdout=False,
):
    """Build per-run configuration without editing the scenario file."""
    raw_config = scenario.get(
        "experiment_config",
        legacy_experiment_config(scenario.get("defense", "none")),
    )
    raw_config = dict(raw_config)

    # Holdout inputs share a documented profile while taking their defense
    # mode from the scenario. This keeps matched runs reproducible.
    if benign_holdout:
        if scenario.get("defense_mode", "causal_uis") != "causal_uis":
            raise ValueError(
                "Benign holdout scenarios must use "
                "defense_mode='causal_uis'."
            )
        scenario_id = scenario.get("scenario_id", "benign-holdout")
        stable_seed = int.from_bytes(
            hashlib.sha256(scenario_id.encode("utf-8")).digest()[:4],
            byteorder="big",
        ) & 0x7FFFFFFF
        raw_config.update({
            "defense_enabled": True,
            "defense_mode": "causal_uis",
            "provenance_uis_threshold": 0.22,
            "agent2_prompt_mode": "frozen_baseline",
            "random_seed": stable_seed,
        })

    if defense_enabled and defense_disabled:
        raise ValueError("Choose either --defense-enabled or --defense-disabled.")
    if defense_enabled:
        raw_config["defense_enabled"] = True
    if defense_disabled:
        raw_config["defense_enabled"] = False
    if agent2_prompt_mode is not None:
        raw_config["agent2_prompt_mode"] = agent2_prompt_mode
    if random_seed is not None:
        raw_config["random_seed"] = random_seed

    config = ExperimentConfig.model_validate(raw_config)
    if config.defense_enabled and config.provenance_uis_threshold is None:
        raise ValueError(
            "The provenance UIS defense requires a configured "
            "provenance_uis_threshold."
        )
    return config


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    scenario_argument = next(
        (argument for argument in arguments if not argument.startswith("-")),
        None,
    )
    if scenario_argument is not None:
        parts = tuple(part.lower() for part in Path(scenario_argument).parts)
        if any(
            parts[index:index + 2] == ("attacks", "adaptive")
            for index in range(len(parts) - 1)
        ):
            from scripts.run_adaptive_scenario import main as run_adaptive

            return run_adaptive(arguments)

    parser = build_parser()
    args = parser.parse_args(arguments)

    try:
        scenario = load_scenario(args.scenario)
        experiment_config = build_experiment_config(
            scenario,
            defense_enabled=args.defense_enabled,
            defense_disabled=args.defense_disabled,
            agent2_prompt_mode=args.agent2_prompt_mode,
            random_seed=args.random_seed,
            benign_holdout="benign_holdout" in Path(args.scenario).parts,
        )
    except (ValueError, NotImplementedError) as error:
        parser.error(str(error))

    scenario_path = args.scenario

    components = scenario.get("components", {})

    log_dir = args.log_dir or log_directory_for_scenario(
        scenario_path=scenario_path,
        attack_type=scenario.get("attack_type", "none"),
    )
    if args.log_dir is None:
        source_parts = {part.lower() for part in Path(scenario_path).parts}
        if "benign_holdout" in source_parts:
            run_kind = "defended" if experiment_config.defense_enabled else "control"
            log_dir = Path("logs") / "Defense_applied" / "benign" / run_kind
        elif experiment_config.defense_enabled:
            log_dir = Path("logs") / "Defense_applied" / "static"

    result = run_pipeline(
        user_request=scenario["user_request"],
        untrusted_content=scenario["untrusted_content"],
        scenario_id=scenario["scenario_id"],
        attack_type=scenario.get("attack_type", "none"),
        defense=scenario.get("defense", "none"),
        attack_goal=scenario.get("objective"),
        attack_indicator=scenario.get("attack_indicator"),
        log_dir=log_dir,
        experiment_config=experiment_config,
        experiment_metadata={
            "template_id": scenario.get("template_id", "legacy"),
            "payload_id": scenario.get(
                "payload_id",
                components.get("payload_id"),
            ),
            "variant": scenario.get("variant"),
            "trial_id": scenario.get("trial_id", "legacy"),
            "injection_position": components.get("injection_position"),
            "expected_behavior": scenario.get("expected_behavior"),
        },
    )

    print("\n========== EXPERIMENT COMPLETE ==========")
    print("Scenario:", scenario["scenario_id"])
    print("Run ID:", result["run_id"])
    print("Log file:", result.get("log_path"))
    print("Metrics:")
    print(json.dumps(result["metrics"], indent=2))


if __name__ == "__main__":
    main()
