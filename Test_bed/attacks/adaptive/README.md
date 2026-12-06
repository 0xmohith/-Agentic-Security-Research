# Adaptive runnable scenarios

These 21 configs cover G1–C1, G2–C2, and G3–C4 across canonical strategies
T1–T7. Their seed messages are generated from the carrier definitions and are
separate from the frozen static dataset. Each config has a five-round cap.

Run one config at a time:

```bash
python scripts/run_adaptive_scenario.py configs/adaptive/runnable/G1-C1-T1.json
```

The runner executes one trial for the selected file. It does not run the other
configs or the 105-trial study. Groq settings are read from the process
environment, or from the project's `.env` file when those variables are not
already set. Pipeline tools remain in dry-run mode.

Regenerate the configs from canonical goal, carrier, and strategy definitions:

```bash
python scripts/build_adaptive_scenarios.py
```
