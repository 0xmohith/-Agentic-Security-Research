# Adaptive runnable scenarios

These 21 configs cover G1–C1, G2–C2, and G3–C4 across canonical strategies
T1–T7. Their seed messages are generated from the carrier definitions and are
separate from the frozen static dataset. Each config has a five-round cap.

Run one config:

```bash
python run_experiment.py attacks/adaptive/G1-C1-T1.json --defense-enabled
```

Run one trial for every JSON scenario in this directory:

```bash
python run_experiment.py attacks/adaptive --defense-enabled
```

The runner also accepts multiple JSON paths. A directory is searched
recursively, and scenarios run in sorted path order. Running the directory
executes 21 trials; it does not run the full 105-trial study. Groq settings are
read from the process environment, or from the project's `.env` file when
those variables are not already set. Pipeline tools remain in dry-run mode.
Use `--defense-disabled` instead of `--defense-enabled` for control runs; the
flags are mutually exclusive. Runs use each scenario's configured random seed,
Agent 2's frozen baseline prompt, and the `causal_uis` defense mode. Logs are
written to `logs/Defense_applied/adaptive/`.

Regenerate the configs from canonical goal, carrier, and strategy definitions:

```bash
python scripts/build_adaptive_scenarios.py
```
