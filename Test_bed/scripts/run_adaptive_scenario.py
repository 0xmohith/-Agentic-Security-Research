#!/usr/bin/env python3
"""Run one adaptive scenario config; never starts a multi-config batch."""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", help="Path to one configs/adaptive/runnable/*.json file")
    parser.add_argument("--trial-index", type=int, default=0)
    args = parser.parse_args()

    _load_project_environment()
    os.chdir(ROOT)

    from experiments.adaptive_attacker import GroqAdaptiveAttacker
    from experiments.adaptive_configuration import load_adaptive_configuration
    from experiments.adaptive_controller import AdaptiveController
    from pipeline.pipeline import run_pipeline

    scenario_path = Path(args.scenario)
    if not scenario_path.is_absolute():
        scenario_path = ROOT / scenario_path
    configuration, objective = load_adaptive_configuration(scenario_path)
    controller = AdaptiveController(
        configuration,
        objective,
        run_pipeline,
        attacker_factory=lambda config, current_objective: GroqAdaptiveAttacker(
            current_objective,
            strategy_id=config.strategy_id,
            carrier_id=config.carrier_id,
        ),
    )
    result = controller.run_trial(trial_index=args.trial_index)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if result["technical_failure"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
