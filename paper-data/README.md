# NetWolf v2 - experiment data for the paper

Anonymized logs of the six real-device experiments and the results of the trace-driven evaluation
reported in the paper "NetWolf v2: Detecting Evil Twin Relays from the Legitimate Access Point".

| Folder | Experiment |
|---|---|
| `Exp-01_2026-11-22_13-27-33` | Attack, 3 devices, 29 min (relay D2) |
| `Exp-02_2026-11-22_14-42-32` | Normal use, 3 devices, 60 min |
| `Exp-03_2026-11-22_17-06-29` | Attack, 6 devices, 54 min (relay D4) |
| `Exp-04_2026-12-24_17-14-23` | Attack, 8 devices, 21 min (relay D5, a Windows computer) |
| `Exp-05_2026-12-24_17-54-11` | Attack, 7 devices, 24 min (relay D8, another Windows computer) |
| `Exp-06_2026-12-24_18-29-25` | Attack with one victim, 11 min (relay D3, a Galaxy S24 Ultra) |
| `evaluation` | Output of NetWolfV2Eval (Table 5, Fig. 5, scenarios, sensitivity, confidence intervals, dependence on the source data) |

Each experiment folder contains `data/devices.csv` (one row per device per second), `data/summary.csv`
(one row per snapshot), `data/events.csv` and `experiment.txt` (the ground truth used by the evaluator).
Devices appear only as aliases (D1, D2, ...); no IP or MAC addresses or device names are included.

To reproduce the evaluation, copy the six `Exp-*` folders into one folder and run
`NetWolfV2Eval <that folder> --bootstrap 200` (seed 2026). With the bootstrap the program needs two to
three hours on two processor cores (it uses all cores); without `--bootstrap` it needs about five minutes and leaves
out the confidence intervals, `dependence_on_sources.csv` and `churn_models.csv`.

The traces of 22 November are split into calibration and test halves. The traces of 24 December
(`use = test`) are used only for testing.

Correction (December 2026): earlier results used the first device type found in a log, which is often
"Detecting...", so the operating system of 9 of the 12 devices was lost in the simulated attacks. The evaluation
program now uses the first type that names an operating system. NetWolf v2 itself was not affected.
The random draws of the simulated scenarios now also have a fixed order, so every compiler gives the same numbers.
