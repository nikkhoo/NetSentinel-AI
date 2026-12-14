# ML Experiment Methodology

Status: **Protocol (no experiment has been run)** · Date: 2026-12-13

This is the pre-registered protocol. It is written before any results exist so the evaluation
design cannot be tuned after the fact. Changes are recorded as new entries in `DECISIONS.md`.

## 1. Research questions

- **RQ1.** How do Random Forest, XGBoost and Isolation Forest compare on CICIDS2017 and UNSW-NB15 for binary (benign vs malicious) detection, on accuracy, FPR, PR-AUC, latency and cost?
- **RQ2.** How much do reported results change between an optimistic random split and leakage-resistant splits (temporal/day-based, official split)?
- **RQ3.** How well does a model trained on one dataset's *common-schema* features transfer to the other dataset (cross-dataset generalisation)?
- **RQ4 (conditional).** How large is the gap between metrics on dataset CSV features and on features extracted by our own PCAP extractor? Requires raw PCAPs plus matching labels; only attempted if feasible. If not attempted it is reported as not done.

No novelty is claimed. These are comparative, reproducibility-oriented questions.

## 2. Datasets

| Dataset | Native features | Notes to verify during validation (not assumed) |
|---|---|---|
| CICIDS2017 (UNB/CIC) | CICFlowMeter flow CSVs | multi-day capture with attack types varying by day; reported quality issues in the literature (duplicates, label problems, NaN/inf values, flow-construction artefacts) — **must be re-checked on the actual files and cited only after verifying the source** |
| UNSW-NB15 (UNSW Canberra) | Argus/Zeek-derived CSVs | provides an official train/test partition — confirm file layout and counts on the supplied files; category + binary label columns |

Licence/usage terms: to be read from the official pages by the user before use and recorded in
`docs/dataset-preparation` (Phase 3). The project never redistributes datasets.

Each dataset is identified in results by name, version/date of download, file list and
**SHA-256 of each file**.

## 3. Feature tracks

- **Benchmark track:** dataset-native columns after removing identifier/leaky columns. Used for RQ1/RQ2 on each dataset individually. Results are *not* applicable to our live extractor.
- **Deployable (common-schema) track:** the subset of features that (a) can be derived from both datasets' columns and (b) our extractor can compute from packets (e.g. duration, fwd/bwd packet and byte counts, protocol, destination port class, TCP flag counts, packet-size statistics, rates). Used for RQ3, production inference, and RQ4.
- The common schema is versioned (`schema_version`), every feature has a definition, unit, derivation per source, and a known-mismatch note, in `docs/ml/feature_schema.md`.

## 4. Label taxonomy

Dataset-native labels are always retained. A mapping file (`configs/labels/*.yaml`) maps them to a
unified taxonomy: `Benign, DoS, DDoS, PortScan, BruteForce, WebAttack, Botnet, Infiltration, Exploit, Reconnaissance, Malware/Backdoor, Other`.
Mapping choices are subjective for some classes and are documented as a threat to validity.
Multiclass experiments report per-class metrics; classes with too few test samples are flagged and
excluded from macro averages only if stated explicitly.

## 5. Data handling and leakage controls

1. Load → validate (schema, dtypes, NaN/inf counts, duplicates, class counts) → write a validation report.
2. Replace ±inf with NaN; record counts. Remove exact-duplicate rows **before** splitting; record how many were removed and how many duplicates crossed class labels (conflicting labels).
3. Drop identifier and context features from model inputs: IP addresses, flow IDs, timestamps, and any column that encodes the capture day/host. Ports are allowed only as engineered features (e.g. well-known/registered/ephemeral class), decided and logged per experiment.
4. Splitting happens **before** any fitting step. Imputers, encoders, scalers and feature selectors are fit on the training split only, saved, and applied unchanged to validation/test.
5. Hyperparameters are tuned on validation data only. The test set is evaluated once per final configuration. Re-running on test after viewing results is recorded as a separate experiment.
6. Unit tests assert: no fit on val/test, schema identical between train and inference, deterministic output for a fixed seed.

## 6. Split strategies

| ID | Strategy | Purpose | Caveat |
|---|---|---|---|
| S1 | Stratified random 60/20/20 (after dedupe) | baseline, comparable with much prior work | known to be optimistic because flows from the same session/attack are highly correlated; always reported **with** a warning |
| S2 | Temporal / capture-day split (CICIDS2017) | simulate unseen traffic periods | attack classes are unevenly distributed across days; some classes may be absent from train or test — report which |
| S3 | Official train/test split (UNSW-NB15), with validation carved from train | comparability with other work | confirm that the distribution differs between partitions; do not tune on test |
| S4 | Cross-dataset (train A → test B) on common schema | generalisation (RQ3) | label taxonomies and feature semantics differ; results expected to be lower and are reported as is |

## 7. Class imbalance

- Report class distribution for every split.
- Primary handling: `class_weight='balanced'` (RF), `scale_pos_weight`/sample weights (XGBoost).
- Optional resampling (e.g. under-sampling) is applied to **training data only**, flagged as a distinct experiment, never to validation/test.
- Headline metrics for imbalanced settings: PR-AUC, recall/TPR at fixed FPR, macro-F1, per-class recall. Accuracy is reported but not used as a headline.

## 8. Models and protocols

| Model | Task | Protocol |
|---|---|---|
| Random Forest | binary, multiclass | seeded; small documented hyperparameter grid evaluated on validation |
| XGBoost | binary, multiclass | seeded; early stopping on validation; small documented grid |
| Isolation Forest | anomaly | trained on **benign-only** training rows; anomaly threshold chosen on validation benign data to meet a stated target FPR (e.g. 1%, 5%), never on test; evaluated as binary detector; `contamination` is not tuned on test. Unsupervised ≠ detects all unknown attacks; stated in results |

Seeds: a fixed base seed (`42`) recorded in each config. For S1 the experiment is repeated over
5 seeds (42–46) and reported as mean ± standard deviation. For deterministic splits (S2/S3) only
model seeds vary.

## 9. Metrics

Binary: accuracy, precision, recall (=TPR), F1, **FPR = FP/(FP+TN)**, ROC-AUC, PR-AUC (average precision), confusion matrix, TPR at fixed FPR.
Multiclass: per-class precision/recall/F1, macro and weighted F1, macro one-vs-rest ROC-AUC/PR-AUC where defined, confusion matrix.
Cost: wall-clock training time; inference latency (per-batch and per-flow, median and p95 over repeated runs after warm-up, batch size stated, single-process); peak memory (RSS via `psutil` sampling and `tracemalloc` where practical). Hardware (CPU, cores, RAM, OS, library versions) is recorded with each run.

Uncertainty: seed variance (S1), optional bootstrap CIs on test metrics. No claim of "significantly better" without a stated test (e.g. McNemar for paired classifiers) and its result.

## 10. Reproducibility record

Each run writes `artifacts/experiments/<EXP-ID>/`:
`config.yaml` (frozen), `result.json` (metrics, curves, confusion matrices, feature importances, timing, memory, counts), `environment.json` (versions, hardware, git commit, dataset hashes), `figures/*.pdf|png`, and for trained models a manifest with SHA-256.
`EXPERIMENT_LOG.md` entries are **generated** from `result.json` by a script; numbers are not typed by hand. Failed runs are logged with the failure reason.

## 11. Offline vs live gap (RQ4 design)

If raw CICIDS2017 PCAPs and labels can be obtained: run our extractor on selected PCAPs, match flows to dataset labels by 5-tuple and time window, compare feature distributions against CICFlowMeter CSV features and measure model performance on both. Known difficulties: label matching ambiguity, timeout differences, size (tens of GB). If infeasible, the paper states that offline-to-live generalisation was **not** evaluated.

## 12. Figures

Confusion matrices, ROC and PR curves (per model, overlaid), feature importance (RF impurity + permutation importance on validation; XGBoost gain), model comparison bars with error bars, latency vs F1 scatter. Generated with matplotlib from `result.json`; vector PDF for the paper.

## 13. Threats to validity (to be extended with real findings)

- Public datasets are synthetic/testbed traffic and may not represent a production network.
- Label noise and dataset-specific artefacts can let models learn the generator rather than the attack.
- Feature-schema mismatch (Section 3) limits transfer of benchmark results.
- Label-taxonomy mapping is partly subjective.
- Hyperparameter search is intentionally small; results are not claimed to be optimal.
- Offline evaluation ignores concept drift, adversarial evasion and operational alert fatigue.
- Single hardware configuration for timings.

## 14. Paper plan (IEEE structure)

Skeleton files (Phase 7): `abstract_draft.md`, `introduction.md`, `related_work.md`, `methodology.md`,
`experimental_setup.md`, `results_template.md`, `conclusion_template.md`, `references.md`.
Results sections remain templates until real results exist. Implemented work and proposed future work are separated explicitly.
