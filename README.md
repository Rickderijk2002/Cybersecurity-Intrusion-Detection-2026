# Cybersecurity Intrusion Detection (JM2030)

Group 3 final project: find the malicious traffic in a DNS capture with a data science technique, write a threat report and present it.

- **Case:** Case 1, DNS tunnelling (see `docs/Case and technique.md`)
- **Technique:** Isolation Forest
- **Due:** 5 Dec 2026, 23:59 (one zip: report PDF, slides, code)
- **Brief and grading criteria:** `assignment/Assignment brief.md`

## Final configuration (as in the report)

| Setting | Value |
|---|---|
| Features | `forced`: `name_bytes`, `uniq_names_300s`, `uniq_ratio_300s`, `norepeat_tol` |
| Window | 300 seconds (rolling, per client and parent domain) |
| Model | Isolation Forest, 300 trees, 256 queries per tree, seeds 0 to 9 |
| Split | in time: fit on 1,274 normal queries, alert line on the next 318, test on 1,831 (222 tunnel) |
| Alert line | `val_max`: highest score on the 318 held-back normal queries |
| Result (mean of 10 seeds) | recall 0.9865, precision 0.9853, FPR 0.21%, PR AUC 0.9934, 1.9 false incidents |

The first tunnel burst (18:04) is a byte-for-byte replay of the second (18:50) and is removed before the features are computed.

## Reproduce the numbers

Needs `data/raw/dns.log` from Canvas (git-ignored).

```bash
python main.py --all --tests                      # prepare data, build features, run feature tests
python -m src.detector --window 300               # final detector, writes data/processed/scores.csv
python -m src.detector --window 300 --checks      # plus fold lines, permutation importance, parameter check
python slides/compute_results.py                  # every number in the slides -> slides/results.json
python -m src.plots                               # figures, including isolation_forest_view_300s.png
```

`python -m src.detector` without `--window 300` uses the earlier 60-second window.

Tests:

```bash
python tests/test_detector.py
python tests/test_features.py
python tests/test_prepare.py
python tests/test_incidents.py
python tests/test_baselines.py
python tests/test_plots.py
python tests/test_variants.py
```

## Layout

| Path | What lives there |
|---|---|
| `assignment/` | The Canvas brief and rubric, copied verbatim |
| `data/raw/` | PCAP and `dns.log`. **Git-ignored**, download from Canvas |
| `src/` | Data preparation (`prepare.py`), features (`features.py`), stress-test variants (`variants.py`), Isolation Forest detector (`detector.py`), evaluation helpers (`evaluation.py`), rule baselines (`baselines.py`), incident grouping (`incidents.py`), figures (`plots.py`) |
| `tests/` | Tests for every module in `src/` |
| `notebooks/` | `01_discovery` (labels, the two bursts), `02_baseline` (normal traffic), `03_features`, `04_results` (main result, rule baselines, incidents, stress tests), `05_evaluation_and_alternatives` (chronological split, windows, thresholds, errors). Figures in `notebooks/figures/` |
| `slides/` | `Group 3 Presentation.pdf` (submitted) and `.html` (with click steps), built by `build_deck.py` from `results.json` |
| `docs/` | Working notes: case and technique choice, task division, investigation log, baseline findings, data dictionary, feature engineering overview. `docs/overview/` holds an early overview with the 60-second setup; the report is the final reference |

## The report

Written in Overleaf by the whole group and not stored in this repo. The submitted PDF is the final reference for all numbers.

## Python setup

```bash
uv venv
uv pip install -r requirements.txt
```

## Team workflow

- Commit notebooks with outputs cleared (`jupyter nbconvert --clear-output --inplace`), so diffs stay readable.
- Never commit the PCAP or `dns.log`.
