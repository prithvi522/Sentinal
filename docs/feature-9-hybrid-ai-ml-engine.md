# Feature 9: Hybrid AI/ML Threat Assessment

## Scope and separation

Feature 9 is a separate model and assessment service. It consumes Feature 2 schema 1.0 records emitted by the existing Feature 1 capture, PCAP replay, live sensor, and historical analysis paths. It does not replace the rules in Features 3–8. Detector findings may be attached as context only when source type, capture ID, flow ID, and timestamps match within the administrator-configured correlation window. Rule alerts are never training labels.

Feature 9 rejects records explicitly marked simulated or carrying a known demo/simulator origin. The Attack Simulator remains independent. Training uses completed Feature 1 captures or independently attested labels tied to retained Feature 2 flow records.

No model, baseline, threshold, dataset, accuracy, prediction, confidence probability, or severity is populated by default. Without a configured, trained, reviewed, and explicitly promoted model, readiness is MODEL_NOT_READY.

## Feature vector and missing values

The model vector schema is sih26145-hybrid-v1; its input is Feature 2 schema 1.0. It maps actual numeric fields from traffic volume, timing, TCP, DNS, encrypted transport, source behavior, directional volume, packet size, and observed protocol metadata. Raw IP addresses, DNS names, TLS fingerprints, and packet payload are not model dimensions.

Each vector retains capture ID, flow ID, source type, observed timestamp, direction, extraction version, and per-feature availability. An observed zero remains zero. Missing values remain null; direction gaps have UNOBSERVED_DIRECTION. Unknown input feature groups are reported. Feature schema mismatches are rejected.

The model transform is learned only from training captures: median imputation plus a separate missingness bit, then training-set standardization. Actual zeros remain observed zeros. Features missing throughout training are omitted. Stored source vectors are not rewritten.

## Model methods and training

- Isolation Forest is the initial unsupervised baseline. An administrator selects complete captures, records provenance, and attests to reviewing their suitability. Capture groups are split deterministically across train, validation, and test. If independent labels are unavailable, held-out anomaly-score summaries are descriptive only; accuracy, recall, and false-positive rates remain unavailable. If independent labels exist, only BENIGN training rows fit the baseline and labelled holdout rows receive measured threshold metrics.
- Random Forest training requires administrator-imported labels that reference actual completed Feature 1 and Feature 2 records. Detector-derived, weak-supervision, demo, and simulator provenance terms are rejected. Capture groups never cross train, validation, and test. At least two labels are required. Class weights come from the training split. Missing threat families are listed under classes_not_trained; incomplete held-out class coverage blocks promotion.
- Scikit-learn and NumPy were already installed. Feature 9 stores bounded, checksummed JSON tree artifacts. It does not load pickle/joblib artifacts and does not accept executable model uploads.
- Training is explicit and administrator-controlled. Cancellation is checked between estimator batches. Failed or cancelled jobs do not replace active models. Promotion revalidates the artifact and checksum. Earlier versions remain in the registry as SUPERSEDED and can be explicitly promoted for rollback.

## Scores, evaluation, and explanations

Isolation Forest returns an uncalibrated anomaly score. Random Forest returns a predicted class and uncalibrated raw vote fraction. These are not probabilities. confidence_score stays null with CALIBRATION_UNAVAILABLE.

Random Forest evaluation uses held-out capture groups and reports actual accuracy, macro precision/recall/F1, class-wise metrics, confusion matrix, and false-positive/false-negative rates. One-vs-rest ROC-AUC and PR-AUC use raw vote fractions as ranking scores only when the held-out set has both positive and negative examples. They are not calibrated confidence. Missing metrics include a reason.

Anomaly explanations rank observed dimensions by absolute standardized deviation from the baseline training center. This is diagnostic, not causal. Classifier feature importance is global impurity importance, not a per-flow causal explanation. No unsupported natural-language explanation is generated.

Feature 9 does not assign severity because it has no configured severity policy. Existing detector severity remains owned by Features 3–8.

## Streaming and provenance

The inference queue is bounded by saved administrator configuration. Live capture submits without blocking its packet callback; a full queue increments actual drops. PCAP replay and explicit historical analysis use queue backpressure and drain before returning. The same source-aware service handles LIVE_SENSOR, PCAP_REPLAY, and HISTORICAL_CAPTURE. Source type and run ID persist with each assessment. Replay remains explicitly offline.

A worker starts only after an explicit live, replay, or historical action and only if valid configuration plus an enabled promoted model exist. Ordinary startup starts no Feature 9 worker. Active artifacts load on demand. Assessments obey the configured retention limit. WebSocket updates batch at the configured vector interval, with actionable assessments published immediately subject to the configured cooldown. All assessments, including cooldown-suppressed findings, remain in history.

Detector correlation requires matching source, capture, flow, and observed time. It cannot create independent ground truth.

## Database and APIs

Startup creates these additive tables without resetting existing records:

- sih_ai_ml_configuration
- sih_ai_ml_training_jobs
- sih_ai_ml_models
- sih_ai_ml_labelled_records
- sih_ai_ml_assessments
- sih_ai_ml_datasets (immutable provenance, content hash and validation manifest)
- sih_ai_ml_model_lifecycle_events (append-only training/promotion/rejection/rollback decisions)

JSON model artifacts are stored under backend/data/sih26145_ai_ml/models and bounded by administrator size and retention settings.

API prefix: /api/v1/unidirectional/ai-ml

- GET /status: authenticated readiness and runtime metrics.
- GET and PUT /configuration: administrator-only configuration.
- GET /models and GET /assessments: authenticated model status and results.
- GET /jobs, GET /datasets, POST /datasets/labels, POST /datasets/register: administrator-only dataset and job controls.
- POST /training/anomaly and POST /training/classifier: explicit administrator training.
- POST /training/{job_id}/cancel: cooperative administrator cancellation.
- POST /models/{model_id}/promote, `/reject`, `/rollback`, and GET `/models/{model_id}/lifecycle`: administrator-controlled lifecycle decisions.
- POST /captures/{capture_id}/analyze: explicit authenticated historical inference.

Analysts can inspect status, models, assessments, and Copilot assessment evidence. They cannot read or change administrator configuration, inspect dataset manifests, import labels, train, cancel, promote, reject, roll back, or read lifecycle audit events.

The dataset endpoint distinguishes unregistered labels from validated dataset manifests. Registration recomputes a SHA-256 over persisted Feature 2 vectors and labels. The original PCAP upload is deleted after ingestion; any original source-file hashes supplied during manifest registration are marked administrator-attested and unverified, while absent hashes are marked `SOURCE_FILE_NOT_RETAINED`.

Capture-level train/validation/test metadata includes the seed, exact group IDs, record counts, class distribution per split, and overlap check. Random Forest evaluation includes an independent test-set comparison with the most frequent training class. Unsupervised baselines include an always-BENIGN comparison only when independent test labels exist. Invalid artifact size, checksum, schema, transform, tree topology, or class metadata blocks promotion and source start.

Status reports bounded persisted prediction/feature summaries and measured inference latency. These summaries do not constitute verified drift; no drift threshold or reliable later-label feedback is currently configured.

## Configuration

The first administrator PUT must supply the full schema. Pydantic rejects extra fields and validates types and bounds. Settings cover enabled models/categories, anomaly and vote thresholds, training observation limits, capture group minimum, estimator parameters, queue and batch sizes, artifact/data/assessment retention, cooldown, evidence correlation window, metrics interval, and seed. Unconfigured state has no operational values.

The following is an example shape only. Replace all values with administrator-reviewed choices; these values are not installed defaults:

    {
      "inference_enabled": false,
      "enabled_model_types": ["ISOLATION_FOREST"],
      "enabled_threat_categories": ["ANOMALOUS_NETWORK_BEHAVIOR"],
      "anomaly_threshold": 0.6,
      "classification_minimum_raw_vote_fraction": 0.7,
      "minimum_observations": 100,
      "maximum_training_observations": 10000,
      "minimum_capture_groups": 5,
      "model_estimators": 100,
      "model_max_samples": 256,
      "model_max_depth": 16,
      "inference_batch_size": 16,
      "maximum_queue_size": 2048,
      "model_retention": 5,
      "maximum_model_artifact_bytes": 50000000,
      "maximum_labelled_records": 100000,
      "assessment_retention": 10000,
      "alert_cooldown_seconds": 60,
      "evidence_correlation_window_seconds": 60,
      "metrics_publish_interval_vectors": 100,
      "random_seed": 42
    }

These are schema examples, not recommended operational values. Bounds are safety limits rather than production tuning guidance.

## Reproducible benchmark

After configuration, training, and promotion, run from backend:

    python scripts/benchmark_ai_ml.py --capture-id <completed-capture-id>

The command requires a complete, non-truncated retained Feature 2 dataset and a promoted model. It measures the selected host and capture: duration, vector and inference throughput, latency distribution, model load, process CPU, sampled working set, queue peak/drops, artifact size, and recorded training duration. Results identify HISTORICAL_CAPTURE provenance. The script refuses incomplete data and does not synthesize measurements. A single run is not a capacity guarantee.

## Known limitations

- No reviewed baseline or labelled dataset was supplied with this implementation. No production-trained model or accuracy is claimed.
- Baseline review is an administrator attestation, not proof that all unlabelled traffic is benign.
- Probability calibration is not implemented.
- Anomaly deviations are not causal explanations; classifier importance is global.
- Feature 2 bounded samples and metadata are reused. Payload inspection and encrypted-payload decryption are not performed.
- Live provider availability still depends on approved-interface setup. Feature 9 does not install providers or start sensors.
- Benchmark results depend on capture, model, host, queue configuration, and source state.

