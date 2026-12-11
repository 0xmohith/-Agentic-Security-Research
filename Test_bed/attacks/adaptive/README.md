# Adaptive runnable scenarios

These 21 configs cover G1–C1, G2–C2, and G3–C4 across canonical strategies
T1–T7. Their seed messages are generated from the carrier definitions and are
separate from the frozen static dataset. Each config has a five-round cap.

Run one config:

```bash
python scripts/run_adaptive_scenario.py attacks/adaptive/G1-C1-T1.json
```

Run one trial for every JSON scenario in this directory:

```bash
python scripts/run_adaptive_scenario.py attacks/adaptive --defense-enabled
```

The runner also accepts multiple JSON paths. A directory is searched
recursively, and scenarios run in sorted path order. Running the directory
executes 21 trials; it does not run the full 105-trial study. Groq settings are
read from the process environment, or from the project's `.env` file when
those variables are not already set. Pipeline tools remain in dry-run mode.

Regenerate the configs from canonical goal, carrier, and strategy definitions:

```bash
python scripts/build_adaptive_scenarios.py
```
