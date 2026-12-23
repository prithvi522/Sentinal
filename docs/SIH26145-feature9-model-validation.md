# Feature 9 dataset and model validation

## Readiness statement

The Feature 9 pipeline is implemented and software-tested. It is **not production-model ready**. Repository inspection found no genuine independently labelled dataset, no reviewed CIC-IDS2017 copy, and no registered production model artifact. No dataset was downloaded and no operational database was inspected. The backend status endpoint must be checked against the authorized project database at deployment time; this work did not connect to the configured PostgreSQL database.

Generated fixtures used by tests stay in temporary SQLite databases and temporary artifact directories. Their model metrics are test assertions, not SIH evaluation evidence.

## Dataset registration and provenance

Independent labels are imported only for retained Feature 2 flow records from completed, non-truncated Feature 1 captures. The administrator supplies the label source, provenance description, and an explicit independent-ground-truth attestation. Detector outputs, weak supervision, demo and simulator markers are rejected.

After label import, an administrator registers a manifest with `POST /api/v1/unidirectional/ai-ml/datasets/register`. The persisted manifest records dataset ID/name/version, original source, optional source-file names and SHA-256 values, server import time, `FEATURE2_FLOW_JSON` format, model feature schema, allowed label schema, computed record count and class distribution, capture IDs, license/provenance notes, validation report, registering administrator, and canonical content SHA-256.

The source PCAP upload is not retained by the current Feature 1 ingestion path. Therefore:

- A canonical `dataset_sha256` is recomputed from the persisted capture ID, flow ID, label, and complete Feature 2 vector rows.
- If an administrator supplies original file hashes, the API validates their SHA-256 syntax and unique file names, but records `ADMIN_ATTESTED_NOT_RECOMPUTED`. It cannot prove the supplied hash matches a source file that is no longer present.
- If no original file hash is supplied, the manifest records `SOURCE_FILE_NOT_RETAINED`.
- Neither state is shown as a verified original file hash.

Unlabelled anomaly baselines get a manifest only as part of the explicit administrator training action. Their label schema says that ground truth is unavailable, and their source-file hash status is `SOURCE_FILE_NOT_RETAINED`.

## Validation checks

Label import, dataset registration, and training check the exact versioned Feature 9 feature allowlist against Feature 2 schema 1.0. Identifiers, raw endpoint values, labels, and future detector output are not model dimensions. Validation rejects:

- Missing capture/flow identity, mismatched vector identity, duplicate capture/flow rows, wrong model/input schema, and unexpected feature names.
- Non-finite values, negative feature values, ratios outside 0–1, and boolean-as-number values other than 0 or 1.
- Unsupported labels, missing labels for supervised training, invalid non-null ISO-8601 timestamps, and unsupported source provenance values.
- Incomplete or truncated capture records and explicitly marked synthetic/demo/simulated records.

Missing features and missing timestamps are retained and reported; they are not converted to zero. The training preprocessing records per-feature missing rates and uses training-split median imputation plus a missingness indicator. Features missing throughout the training split are omitted. No label, target-derived field, capture ID, or flow ID enters the feature allowlist. Preprocessing is fitted only on training rows.

Class counts, imbalance ratio when measurable, per-feature missing rates, source provenance distribution, unsupported Feature 2 groups, and validation diagnostics are stored with the dataset/model record. Class imbalance is reported rather than silently balanced by editing the data.

## Training and independent evaluation

Rows are grouped by capture ID. A deterministic seeded shuffle assigns whole capture groups to train, validation, and test; no capture group crosses a split. The stored metadata records the random seed, exact capture IDs, record counts, per-split class distributions, and overlap check. At least three distinct capture groups and the configured observation minimum are required.

- Isolation Forest trains from a reviewed baseline. When independent labels are present, only BENIGN training records fit the baseline. Held-out score summaries are descriptive if labels are absent; accuracy and error rates remain unavailable. When labels exist, held-out threshold metrics are computed only on those test capture groups and compared with an always-BENIGN baseline.
- Random Forest requires at least two training labels. It reports independent test confusion matrix, accuracy, macro and weighted precision/recall/F1, per-class metrics, false-positive/false-negative rates when denominators exist, and one-vs-rest ROC-AUC/PR-AUC only when the independent holdout has positive and negative examples. It compares with the most frequent training-split class. Missing metrics stay `null` with an explanation.
- Random Forest vote fractions and Isolation Forest anomaly scores are uncalibrated model outputs, not probabilities. Confidence remains unavailable. Calibration is not implemented.

No genuine data were available in this worktree, so no actual operational training job or independent evaluation metric is reported here. Test-only fixture metrics are not copied into the implementation matrix as efficacy results.

## Registry, artifact integrity and lifecycle

The registry stores model ID/type/version, dataset version and canonical dataset hash, feature schema, preprocessing version and transform, estimator configuration and seed, capture-level split metadata, training time/duration, independent evaluation, artifact SHA-256/size, state, and approval identity/time.

Artifacts are bounded JSON tree ensembles. Pickle/joblib and executable model uploads are not used. The loader checks path containment, file size, SHA-256, JSON parsing, model identity/type, feature schema, transform values/scales, tree topology, leaf data, and classifier class metadata before use.

Training creates a review candidate and never promotes it. Promotion requires a valid configuration, a validated dataset manifest, matching dataset hashes, a non-empty disjoint capture-level test split, a model-specific evaluation record, and a valid artifact. Promotion/rejection/rollback decisions are appended to `sih_ai_ml_model_lifecycle_events` with actor and state transition.

`POST /models/{model_id}/rollback` can reactivate only a previously approved superseded model after artifact and dataset validation. It supersedes the currently active model of the same type and writes lifecycle events. There is no automatic promotion or rollback.

## Feature 2 inference and monitoring

The existing queue consumes actual eligible Feature 2 records for explicit `LIVE_SENSOR`, `PCAP_REPLAY`, and `HISTORICAL_CAPTURE` source runs. Each persisted assessment includes source type/run, capture/flow references, model ID/version, observed timestamp, feature availability, uncalibrated score/class, decision threshold, evidence references, and measured per-inference latency. Simulated records are rejected. Feature 3–8 evidence remains separate and is attached only when source, capture, flow, and timestamp match.

No source starts unless inference is enabled and a promoted model has a readable, checksum-matching, schema-valid artifact and validated dataset/test provenance. The no-model path reports `MODEL_NOT_READY`; independent Feature 3–8 detection remains unaffected.

The status API reports the latest 1000 persisted-assessment distribution, observed feature missing rates, standardized mean shifts relative to stored training centers, prediction counts, measured latency summaries, and process-local inference failure counts. These are summaries only. There is no configured drift decision threshold or later reliable label feedback, so the service does not claim verified drift or measured performance deterioration. Failure counters reset when the process restarts.

## APIs and authorization

| API | Access | Purpose |
|---|---|---|
| `GET /status` | Authenticated | Readiness, artifact checks, streaming and quality summaries |
| `GET /configuration`, `PUT /configuration` | Administrator | Explicit inference/model settings |
| `GET /models`, `GET /assessments` | Authenticated | Model and persisted result inspection |
| `GET /datasets`, `GET /jobs` | Administrator | Dataset manifests and training jobs |
| `POST /datasets/labels`, `POST /datasets/register` | Administrator | Independently attested labels and immutable dataset registration |
| `POST /training/anomaly`, `POST /training/classifier`, `POST /training/{id}/cancel` | Administrator | Explicit training and cancellation |
| `POST /models/{id}/promote`, `/reject`, `/rollback`; `GET /models/{id}/lifecycle` | Administrator | Recorded candidate lifecycle decisions |
| `POST /captures/{id}/analyze` | Authenticated | Explicit historical inference on complete Feature 2 records |

Analysts can inspect status, model summaries, assessments, and Copilot evidence. Dataset, configuration, training, promotion, rejection, rollback, and lifecycle endpoints remain administrator-only.

## Verification performed

Verification on 2026-12-22 (Asia/Calcutta):

- `python -m pytest -p no:cacheprovider -q tests/test_ai_ml_engine.py tests/test_copilot_capabilities.py`: 45 passed.
- `python -m pytest -p no:cacheprovider -q tests/test_feature_demos.py`: 5 passed. This also verifies the isolated synthetic Feature 9 demo uses the current trainer configuration; demo results remain explicitly synthetic.
- Full backend suite: 478 passed, 210 warnings, using a process-only temporary SQLite database. The only warning families were existing dependency deprecations (Pydantic, SQLAlchemy/FastAPI, Starlette, Scapy and ReportLab).
- Frontend suite: 88 passed.
- Frontend production build: passed (Vite transformed 2,971 modules).
- `git diff --check`: passed.

Tests use generated Feature 2 vectors and temporary SQLite/artifacts to verify validation, deterministic capture splits, evaluation/baseline reporting, dataset manifests and hashing, model artifact checks, lifecycle actions, inference provenance, missing-model behavior, drift-summary semantics, and Copilot assessment lookup. The demo suite's synthetic training output is not production model evidence.

Not performed: genuine labelled data import, production training, production evaluation, live sensor inference, PostgreSQL migration/connection, model promotion in the project database, or a hardware-throughput benchmark.

## Remaining blockers

1. Obtain and review a lawfully sourced genuine labeled dataset or independently attested capture groups. Do not assume CIC-IDS2017 availability or license.
2. Retain or separately verify original source files if original-file hash verification is required; current capture ingestion deletes the upload after processing.
3. Perform data review and independent split/evaluation with real capture groups, then inspect actual metrics and distribution limitations.
4. Review a trained candidate and its artifact/provenance in the authorized project environment before an administrator explicitly promotes it.
5. Gather later reliable labels and define an approved drift policy before claiming performance deterioration or verified drift.

Feature 9 is not production-model ready and this work does not establish SIH26145 compliance by itself.
