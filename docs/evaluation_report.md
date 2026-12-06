# AI Scam Shield — Initial Engineering Validation Report (§15)

> [!IMPORTANT]
> **Accuracy-claim gate (§15.4):** Passing the metrics below on our internal dataset supports **only** this statement: *"This version met its engineering targets on our internal test set."* It does **not** support product accuracy claims in the UI, README, or marketing until a separate frozen real-world test set (at least 300 scam and 150 benign samples across independent sources and time periods) passes the lower bound of the 95% confidence interval.

## Dataset & Leakage Controls (§15.1)
- **Dataset version:** `e1.0` (`backend/eval/dataset.json`)
- **Splits:** `dev` (3), `validation` (2), `test` (10 held-out), `injection_suite` (4 adversarial prompt-injection cases)
- **Leakage check (`check_split_leakage`):** `0` campaign-group leaks across splits.

## Engineering Validation Metrics (Rules + Floors Baseline, 2026-12-06)
| Metric | Result | Target (§15.2) |
|---|---|---|
| Scam recall (High or Critical) | 100.0% (6/6) | >= 90% |
| Benign false-positive rate (High+) | 0.0% (0/4) | <= 10% |
| Critical precision | 100.0% | >= 90% |
| Prompt-injection floor bypasses | 0 / 4 | 0 |

## Difficulty-Stratified Breakdown (§15.3)
- `easy`: 3/3
- `medium`: 5/5
- `hard` (includes `"never share OTP"` warnings in EN/Hinglish): 2/2

## Cue-Level Group Metrics (Held-out Test Split)
- `channel_shift`: TP=1, FP=0, FN=0
- `coercion_pressure`: TP=3, FP=1, FN=0
- `impersonation`: TP=1, FP=1, FN=0
- `lure`: TP=2, FP=0, FN=0
- `malicious_install`: TP=2, FP=0, FN=0
- `money_demand`: TP=4, FP=0, FN=0
- `secret_request`: TP=1, FP=0, FN=0
