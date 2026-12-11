#!/usr/bin/env python3
"""Run one or more adaptive scenario configs; one trial per config."""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "scenarios",
        nargs="+",
        help="JSON scenario path(s) or directory containing adaptive scenarios.",
    )
    parser.add_argument("--trial-index", type=int, default=0)
    parser.add_argument(
        "--log-dir",
        type=Path,
        help="Override the adaptive execution log directory.",
    )
    parser.add_argument(
        "--defense-enabled",
        action="store_true",
        help="Enable the configured defense for this run only.",
    )
    return parser


def _expand_scenario_paths(scenarios: list[str]) -> list[Path]:
    paths = []
    for scenario in scenarios:
        path = Path(scenario)
        if not path.is_absolute():
            path = ROOT / path
        if path.is_dir():
            matches = sorted(
                candidate
                for candidate in path.rglob("*.json")
                if candidate.is_file()
            )
            if not matches:
                raise ValueError(f"No JSON scenarios found in directory: {path}")
            paths.extend(matches)
        elif path.is_file() and path.suffix.lower() == ".json":
            paths.append(path)
        elif path.is_file():
            raise ValueError(f"Scenario file must be JSON: {path}")
        else:
            raise ValueError(f"Scenario file or directory does not exist: {path}")

    return list(dict.fromkeys(path.resolve() for path in paths))


def _load_project_environment() -> None:
    env_path = ROOT / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if key in {"GROQ_API_KEY", "ADAPTIVE_ATTACKER_MODEL"}:
            os.environ.setdefault(key, value)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        scenario_paths = _expand_scenario_paths(args.scenarios)
    except ValueError as exc:
        parser.error(str(exc))

    _load_project_environment()
    os.chdir(ROOT)

    from experiments.adaptive_attacker import GroqAdaptiveAttacker
    from experiments.adaptive_configuration import load_adaptive_configuration
    from experiments.adaptive_controller import AdaptiveController
    from pipeline.pipeline import run_pipeline

    results = []
    for scenario_path in scenario_paths:
        configuration, objective = load_adaptive_configuration(
            scenario_path,
            defense_enabled=args.defense_enabled,
        )
        controller = AdaptiveController(
            configuration,
            objective,
            run_pipeline,
            output_dir=args.log_dir,
            attacker_factory=lambda config, current_objective: GroqAdaptiveAttacker(
                current_objective,
                strategy_id=config.strategy_id,
                carrier_id=config.carrier_id,
            ),
        )
        results.append(controller.run_trial(trial_index=args.trial_index))

    output = (
        results[0]
        if len(results) == 1
        else [
            {"scenario": str(scenario_path), "result": result}
            for scenario_path, result in zip(scenario_paths, results)
        ]
    )
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return int(any(result["technical_failure"] for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
