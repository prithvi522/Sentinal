"""Reproducible, capture-group-aware training and safe JSON artifact encoding."""
from __future__ import annotations

import math
import hashlib
import json
import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.utils.class_weight import compute_class_weight

from app.services.unidirectional.feature_vectors import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, INPUT_FEATURE_SCHEMA_VERSION


class TrainingError(ValueError):
    pass


class TrainingCancelled(RuntimeError):
    pass


ALLOWED_LABELS = {
    "BENIGN", "DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING", "ENCRYPTED_TRAFFIC_ANOMALY",
    "RECONNAISSANCE", "DATA_EXFILTRATION",
}


def validate_training_rows(rows: list[dict[str, Any]], *, require_labels: bool = False) -> dict[str, Any]:
    """Validate the exact versioned Feature 2 vector contract without imputing or dropping rows."""
    if not rows:
        raise TrainingError("Dataset contains no Feature 2 records.")
    errors: list[str] = []
    identities: set[tuple[str, str]] = set()
    label_counts: Counter[str] = Counter()
    missing_counts = Counter()
    source_counts = Counter()
    unsupported_groups: set[str] = set()
    missing_timestamps = 0
    for index, row in enumerate(rows):
        capture_id = row.get("capture_id")
        flow_id = row.get("flow_id")
        vector = row.get("vector")
        prefix = f"record[{index}]"
        if not isinstance(capture_id, str) or not capture_id.strip():
            errors.append(f"{prefix}.capture_id is missing")
        if not isinstance(flow_id, str) or not flow_id.strip():
            errors.append(f"{prefix}.flow_id is missing")
        if isinstance(capture_id, str) and isinstance(flow_id, str):
            identity = (capture_id, flow_id)
            if identity in identities:
                errors.append(f"{prefix} duplicates capture/flow identity {capture_id}/{flow_id}")
            identities.add(identity)
        if not isinstance(vector, dict):
            errors.append(f"{prefix}.vector must be an object")
            continue
        if vector.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
            errors.append(f"{prefix}.feature_schema_version is incompatible")
        if vector.get("input_feature_schema_version") != INPUT_FEATURE_SCHEMA_VERSION:
            errors.append(f"{prefix}.input_feature_schema_version is incompatible")
        if vector.get("capture_id") != capture_id or vector.get("flow_id") != flow_id:
            errors.append(f"{prefix} vector capture_id/flow_id does not match its record identity")
        if vector.get("feature_names") != list(FEATURE_NAMES):
            errors.append(f"{prefix}.feature_names does not match the supported Feature 9 allowlist")
        values = vector.get("values")
        if not isinstance(values, dict) or set(values) != set(FEATURE_NAMES):
            errors.append(f"{prefix}.values must contain exactly the supported Feature 9 feature names")
            continue
        for name in FEATURE_NAMES:
            value = values[name]
            if value is None:
                missing_counts[name] += 1
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                errors.append(f"{prefix}.values.{name} must be a finite number or null")
                continue
            number = float(value)
            if number < 0:
                errors.append(f"{prefix}.values.{name} must be non-negative")
            if name.endswith("_ratio") and number > 1:
                errors.append(f"{prefix}.values.{name} must be between 0 and 1")
            if name in {"encrypted_metadata_available", "protocol_tcp", "protocol_udp", "protocol_icmp", "protocol_dns", "protocol_tls_quic", "protocol_other"} and number not in {0.0, 1.0}:
                errors.append(f"{prefix}.values.{name} must be 0 or 1")
        timestamp = vector.get("timestamp")
        if timestamp is None:
            missing_timestamps += 1
        elif not isinstance(timestamp, str):
            errors.append(f"{prefix}.timestamp must be an ISO-8601 string or null")
        else:
            try:
                parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                if parsed.utcoffset() is None:
                    errors.append(f"{prefix}.timestamp must include a UTC offset")
            except (ValueError, OverflowError):
                errors.append(f"{prefix}.timestamp is not a valid ISO-8601 timestamp")
        source = vector.get("source_type")
        if source is not None:
            if source not in {"LIVE_SENSOR", "PCAP_REPLAY", "HISTORICAL_CAPTURE"}:
                errors.append(f"{prefix}.source_type is unsupported")
            else:
                source_counts[source] += 1
        unsupported_groups.update(item for item in (vector.get("unsupported_input_feature_groups") or []) if isinstance(item, str))
        label = row.get("label")
        if label is None:
            if require_labels:
                errors.append(f"{prefix}.label is required for supervised training")
        elif label not in ALLOWED_LABELS:
            errors.append(f"{prefix}.label is unsupported")
        else:
            label_counts[str(label)] += 1
    if errors:
        detail = "; ".join(errors[:30])
        if len(errors) > 30:
            detail += f"; and {len(errors) - 30} additional validation errors"
        raise TrainingError("Dataset validation failed: " + detail)
    counts = dict(sorted(label_counts.items()))
    nonzero = [value for value in label_counts.values() if value > 0]
    return {
        "validation_state": "VALIDATED",
        "record_count": len(rows),
        "capture_count": len({str(row["capture_id"]) for row in rows}),
        "class_distribution": counts,
        "class_imbalance_ratio": max(nonzero) / min(nonzero) if len(nonzero) >= 2 else None,
        "class_imbalance_status": "MEASURED" if len(nonzero) >= 2 else "NOT_APPLICABLE_OR_SINGLE_CLASS",
        "missing_timestamp_count": missing_timestamps,
        "missing_feature_counts": {name: int(missing_counts[name]) for name in FEATURE_NAMES if missing_counts[name]},
        "missing_feature_rates": {name: missing_counts[name] / len(rows) for name in FEATURE_NAMES},
        "source_provenance_distribution": dict(sorted(source_counts.items())),
        "unsupported_input_feature_groups": sorted(unsupported_groups),
        "duplicate_record_identities": 0,
        "non_finite_values": 0,
        "out_of_range_values": 0,
        "target_or_identifier_features_excluded": True,
        "feature_allowlist": list(FEATURE_NAMES),
        "preprocessing_fit_scope": "TRAIN_SPLIT_ONLY",
    }


def canonical_dataset_sha256(rows: list[dict[str, Any]]) -> str:
    canonical = [
        {"capture_id": row.get("capture_id"), "flow_id": row.get("flow_id"),
         "label": row.get("label"), "vector": row.get("vector")}
        for row in rows
    ]
    canonical.sort(key=lambda item: (str(item.get("capture_id") or ""), str(item.get("flow_id") or ""), str(item.get("label") or "")))
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _fit_in_chunks(estimator: Any, x_values: np.ndarray, y_values: np.ndarray | None,
                   estimator_count: int, cancel_event: threading.Event | None) -> Any:
    step = min(25, estimator_count)
    current = step
    estimator.set_params(n_estimators=current)
    while True:
        if cancel_event is not None and cancel_event.is_set():
            raise TrainingCancelled("Training cancelled by administrator.")
        estimator.fit(x_values, y_values) if y_values is not None else estimator.fit(x_values)
        if current >= estimator_count:
            return estimator
        current = min(estimator_count, current + step)
        estimator.set_params(n_estimators=current)


def _capture_splits(rows: list[dict[str, Any]], seed: int) -> dict[str, list[str]]:
    groups = sorted({str(row["capture_id"]) for row in rows if row.get("capture_id")})
    if len(groups) < 3:
        raise TrainingError("At least three distinct completed capture groups are required for leakage-safe train/validation/test splits.")
    rng = np.random.RandomState(seed)
    shuffled = list(groups)
    rng.shuffle(shuffled)
    count = len(shuffled)
    test_count = max(1, int(round(count * 0.2)))
    validation_count = max(1, int(round(count * 0.2)))
    while count - test_count - validation_count < 1:
        if test_count >= validation_count and test_count > 1:
            test_count -= 1
        elif validation_count > 1:
            validation_count -= 1
        else:
            raise TrainingError("Unable to create non-empty capture-level train, validation, and test splits.")
    test = shuffled[:test_count]
    validation = shuffled[test_count:test_count + validation_count]
    train = shuffled[test_count + validation_count:]
    return {"train": train, "validation": validation, "test": test}


def _indices(rows: list[dict[str, Any]], groups: list[str]) -> list[int]:
    allowed = set(groups)
    return [index for index, row in enumerate(rows) if str(row.get("capture_id")) in allowed]


def _fit_transform_state(rows: list[dict[str, Any]], indices: list[int]) -> tuple[dict[str, Any], np.ndarray]:
    active = [name for name in FEATURE_NAMES if any(row["vector"]["values"].get(name) is not None for row in (rows[i] for i in indices))]
    if not active:
        raise TrainingError("No observed numeric features are available in the training captures.")
    centers: dict[str, float] = {}
    scales: dict[str, float] = {}
    imputed: list[list[float]] = []
    masks: list[list[float]] = []
    for name in active:
        observed = [float(rows[i]["vector"]["values"][name]) for i in indices if rows[i]["vector"]["values"].get(name) is not None]
        centers[name] = float(np.median(observed))
    for index in indices:
        values: list[float] = []
        missing: list[float] = []
        for name in active:
            value = rows[index]["vector"]["values"].get(name)
            absent = value is None
            values.append(centers[name] if absent else float(value))
            missing.append(1.0 if absent else 0.0)
        imputed.append(values)
        masks.append(missing)
    matrix = np.asarray(imputed, dtype=np.float64)
    mask_matrix = np.asarray(masks, dtype=np.float64)
    means = matrix.mean(axis=0)
    stds = matrix.std(axis=0)
    stds[stds == 0] = 1.0
    mask_means = mask_matrix.mean(axis=0)
    mask_stds = mask_matrix.std(axis=0)
    mask_stds[mask_stds == 0] = 1.0
    normalized = (matrix - means) / stds
    normalized_masks = (mask_matrix - mask_means) / mask_stds
    state = {
        "feature_names": active,
        "dropped_all_missing_features": [name for name in FEATURE_NAMES if name not in active],
        "imputation_medians": centers,
        "normalization_means": {name: float(means[i]) for i, name in enumerate(active)},
        "normalization_scales": {name: float(stds[i]) for i, name in enumerate(active)},
        "missing_mask_means": {name: float(mask_means[i]) for i, name in enumerate(active)},
        "missing_mask_scales": {name: float(mask_stds[i]) for i, name in enumerate(active)},
        "missing_strategy": "Training-set median imputation plus a separately normalized missingness indicator; actual zero values remain observed zeros. Features missing in all training records are omitted.",
    }
    return state, np.concatenate([normalized, normalized_masks], axis=1)


def transform_one(vector: dict[str, Any], transform: dict[str, Any]) -> tuple[list[float], dict[str, float]]:
    names = transform["feature_names"]
    values = vector.get("values") or {}
    imputed: list[float] = []
    missing: list[float] = []
    observed: dict[str, float] = {}
    for name in names:
        value = values.get(name)
        absent = value is None
        numeric = float(transform["imputation_medians"][name]) if absent else float(value)
        observed[name] = numeric
        imputed.append((numeric - float(transform["normalization_means"][name])) / float(transform["normalization_scales"][name]))
        missing_bit = 1.0 if absent else 0.0
        missing.append((missing_bit - float(transform["missing_mask_means"][name])) / float(transform["missing_mask_scales"][name]))
    return imputed + missing, observed


def _serialize_trees(estimators: list[Any], *, include_class_values: bool) -> list[dict[str, Any]]:
    serialized = []
    for estimator in estimators:
        tree = estimator.tree_
        item = {
            "children_left": tree.children_left.tolist(),
            "children_right": tree.children_right.tolist(),
            "feature": tree.feature.tolist(),
            "threshold": [float(value) for value in tree.threshold],
        }
        if include_class_values:
            item["values"] = tree.value[:, 0, :].tolist()
        else:
            item["n_node_samples"] = tree.n_node_samples.tolist()
        serialized.append(item)
    return serialized


def _classification_metrics(y_true: list[str], y_pred: list[str], labels: list[str]) -> dict[str, Any]:
    matrix = confusion_matrix(y_true, y_pred, labels=labels)
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0,
    )
    weighted_precision, weighted_recall, weighted_f1, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, average="weighted", zero_division=0,
    )
    per_class = {
        label: {"precision": float(precision[i]), "recall": float(recall[i]), "f1": float(f1[i]), "support": int(support[i])}
        for i, label in enumerate(labels)
    }
    false_positive_rates: list[float | None] = []
    false_negative_rates: list[float | None] = []
    for index in range(len(labels)):
        tp = int(matrix[index, index])
        fn = int(matrix[index, :].sum() - tp)
        fp = int(matrix[:, index].sum() - tp)
        tn = int(matrix.sum() - tp - fn - fp)
        false_positive_rates.append(fp / (fp + tn) if fp + tn else None)
        false_negative_rates.append(fn / (fn + tp) if fn + tp else None)
    available_fpr = [value for value in false_positive_rates if value is not None]
    available_fnr = [value for value in false_negative_rates if value is not None]
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision_macro": float(np.mean(precision)), "recall_macro": float(np.mean(recall)),
        "f1_macro": float(np.mean(f1)), "precision_weighted": float(weighted_precision),
        "recall_weighted": float(weighted_recall), "f1_weighted": float(weighted_f1),
        "per_class": per_class,
        "confusion_matrix": {"labels": labels, "values": matrix.tolist()},
        "false_positive_rate_macro": float(np.mean(available_fpr)) if available_fpr else None,
        "false_negative_rate_macro": float(np.mean(available_fnr)) if available_fnr else None,
        "false_positive_rate_unavailable_classes": [labels[i] for i, value in enumerate(false_positive_rates) if value is None],
        "false_negative_rate_unavailable_classes": [labels[i] for i, value in enumerate(false_negative_rates) if value is None],
        "roc_auc": None, "pr_auc": None,
        "auc_unavailable_reason": "This model exposes uncalibrated hard-vote outputs; calibrated class probabilities are not implemented.",
    }


def _ranking_metrics(y_true: list[str], labels: list[str], scores: np.ndarray) -> dict[str, Any]:
    per_class: dict[str, Any] = {}
    roc_values: list[float] = []
    pr_values: list[float] = []
    for index, label in enumerate(labels):
        actual = np.asarray([item == label for item in y_true], dtype=np.int8)
        if not actual.any() or actual.all():
            per_class[label] = {"roc_auc": None, "pr_auc": None, "unavailable_reason": "Held-out capture groups do not contain both positive and negative examples."}
            continue
        auc = float(roc_auc_score(actual, scores[:, index]))
        pr = float(average_precision_score(actual, scores[:, index]))
        per_class[label] = {"roc_auc": auc, "pr_auc": pr, "score_semantics": "Uncalibrated Random Forest vote fraction used only as a ranking score."}
        roc_values.append(auc)
        pr_values.append(pr)
    return {
        "roc_auc": float(np.mean(roc_values)) if roc_values else None,
        "pr_auc": float(np.mean(pr_values)) if pr_values else None,
        "per_class": per_class,
        "score_semantics": "Macro one-vs-rest ranking metrics over uncalibrated Random Forest vote fractions; these scores are not confidence probabilities.",
        "unavailable_reason": None if roc_values else "Insufficient positive and negative examples in held-out capture groups.",
    }


def train_model(
    *, model_type: str, rows: list[dict[str, Any]], configuration: dict[str, Any],
    dataset_version: str, baseline_description: str | None = None,
    requested_model_version: str | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    quality = validate_training_rows(rows, require_labels=model_type == "RANDOM_FOREST")
    if len(rows) > configuration["maximum_training_observations"]:
        raise TrainingError(f"Dataset contains {len(rows)} observations; maximum_training_observations is {configuration['maximum_training_observations']}.")
    splits = _capture_splits(rows, configuration["random_seed"])
    if len({group for groups in splits.values() for group in groups}) < configuration["minimum_capture_groups"]:
        raise TrainingError("Selected training data has fewer distinct capture groups than minimum_capture_groups.")
    if len(rows) < configuration["minimum_observations"]:
        raise TrainingError(f"Only {len(rows)} observations are available; minimum_observations is {configuration['minimum_observations']}.")
    train_indices = _indices(rows, splits["train"])
    validation_indices = _indices(rows, splits["validation"])
    test_indices = _indices(rows, splits["test"])
    if model_type == "ISOLATION_FOREST" and any(row.get("label") for row in rows):
        non_benign_train = [rows[i] for i in train_indices if rows[i].get("label") not in {None, "BENIGN"}]
        if non_benign_train:
            raise TrainingError("A selected baseline contains independently labelled threat observations in the training split; remove or relabel those captures before baseline fitting.")
        train_indices = [i for i in train_indices if rows[i].get("label") == "BENIGN"]
        if len(train_indices) < configuration["minimum_observations"]:
            raise TrainingError("Independently labelled baseline training has fewer BENIGN observations than minimum_observations.")
    transform, x_train = _fit_transform_state(rows, train_indices)
    x_validation = np.asarray([transform_one(rows[i]["vector"], transform)[0] for i in validation_indices], dtype=np.float64)
    x_test = np.asarray([transform_one(rows[i]["vector"], transform)[0] for i in test_indices], dtype=np.float64)
    model_id = __import__("uuid").uuid4().hex
    trained_at = datetime.now(timezone.utc).isoformat()
    class_distribution_by_split = {
        split_name: dict(sorted(Counter(str(rows[index]["label"]) for index in indices if rows[index].get("label")).items()))
        for split_name, indices in (("train", train_indices), ("validation", validation_indices), ("test", test_indices))
    }
    record_count_by_split = {"train": len(train_indices), "validation": len(validation_indices), "test": len(test_indices)}
    capture_count_by_split = {name: len(groups) for name, groups in splits.items()}
    split_details = {
        "strategy": "deterministic capture/session-group split; related rows remain within one split",
        "random_seed": configuration["random_seed"],
        "capture_ids_by_split": splits,
        "capture_count_by_split": capture_count_by_split,
        "record_count_by_split": record_count_by_split,
        "class_distribution_by_split": class_distribution_by_split,
        "capture_overlap": False,
    }
    metadata: dict[str, Any] = {
        "model_id": model_id, "model_type": model_type, "model_version": requested_model_version or f"{model_type.lower()}-{trained_at.replace(':', '').replace('-', '')}",
        "dataset_version": dataset_version, "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "input_feature_schema_version": "1.0", "trained_at": trained_at,
        "dataset_sha256": canonical_dataset_sha256(rows),
        "data_quality": quality,
        "training_data": {"observations": len(rows), "features": len(transform["feature_names"]), "feature_names": transform["feature_names"],
                          "capture_count": len({str(row["capture_id"]) for row in rows}), **split_details},
        "transform": transform,
        "evaluation": {},
        "calibration_status": "CALIBRATION_UNAVAILABLE",
        "confidence_score_available": False,
    }
    artifact: dict[str, Any] = {
        "format": "sentinel-safe-json-tree-ensemble-v1", "model_id": model_id,
        "model_type": model_type, "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "input_feature_schema_version": "1.0", "transform": transform,
    }

    if model_type == "ISOLATION_FOREST":
        estimator = IsolationForest(
            n_estimators=min(25, configuration["model_estimators"]),
            max_samples=min(configuration["model_max_samples"], len(train_indices)),
            contamination="auto", random_state=configuration["random_seed"], n_jobs=1,
            warm_start=True,
        )
        estimator = _fit_in_chunks(estimator, x_train, None, configuration["model_estimators"], cancel_event)
        tree_rows = _serialize_trees(estimator.estimators_, include_class_values=False)
        artifact.update({"trees": tree_rows, "max_samples": int(estimator.max_samples_)})
        test_scores = [-float(value) for value in estimator.score_samples(x_test)]
        validation_scores = [-float(value) for value in estimator.score_samples(x_validation)]
        labelled_test = [(rows[index].get("label"), score) for index, score in zip(test_indices, test_scores)
                         if rows[index].get("label") in {"BENIGN", "DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING",
                                                          "ENCRYPTED_TRAFFIC_ANOMALY", "RECONNAISSANCE", "DATA_EXFILTRATION"}]
        labelled_validation = [(rows[index].get("label"), score) for index, score in zip(validation_indices, validation_scores)
                               if rows[index].get("label") in {"BENIGN", "DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING",
                                                               "ENCRYPTED_TRAFFIC_ANOMALY", "RECONNAISSANCE", "DATA_EXFILTRATION"}]
        anomaly_threshold = float(configuration["anomaly_threshold"])
        def anomaly_metrics(labelled):
            if not labelled:
                return None
            actual = ["ANOMALOUS_NETWORK_BEHAVIOR" if label != "BENIGN" else "BENIGN" for label, _ in labelled]
            predicted = ["ANOMALOUS_NETWORK_BEHAVIOR" if score >= anomaly_threshold else "BENIGN" for _, score in labelled]
            return _classification_metrics(actual, predicted, ["BENIGN", "ANOMALOUS_NETWORK_BEHAVIOR"])
        labelled_test_metrics = anomaly_metrics(labelled_test)
        labelled_validation_metrics = anomaly_metrics(labelled_validation)
        benign_test_baseline = None
        if labelled_test:
            actual = ["ANOMALOUS_NETWORK_BEHAVIOR" if label != "BENIGN" else "BENIGN" for label, _ in labelled_test]
            benign_test_baseline = _classification_metrics(
                actual, ["BENIGN"] * len(actual), ["BENIGN", "ANOMALOUS_NETWORK_BEHAVIOR"],
            )
        metadata.update({
            "validation_status": "BASELINE_REVIEWED",
            "baseline_description": baseline_description,
            "evaluation": {
                "accuracy": labelled_test_metrics["accuracy"] if labelled_test_metrics else None,
                "precision": labelled_test_metrics["precision_macro"] if labelled_test_metrics else None,
                "recall": labelled_test_metrics["recall_macro"] if labelled_test_metrics else None,
                "f1": labelled_test_metrics["f1_macro"] if labelled_test_metrics else None,
                "metrics_unavailable_reason": None if labelled_test_metrics else "Independent labelled holdout observations are unavailable for this baseline dataset.",
                "labelled_validation_metrics": labelled_validation_metrics,
                "labelled_test_metrics": labelled_test_metrics,
                "baseline_comparison": {
                    "baseline": "always BENIGN on independently labelled test records",
                    "test_metrics": benign_test_baseline,
                    "unavailable_reason": None if benign_test_baseline else "Independent labelled test capture groups are unavailable.",
                },
                "ground_truth_available": bool(labelled_test),
                "metrics_semantics": "Labelled holdout metrics are computed only from independently attested labels retained for test capture groups; no accuracy is reported without them.",
                "validation_anomaly_score_summary": {
                    "count": len(validation_scores), "minimum": float(min(validation_scores)),
                    "median": float(np.median(validation_scores)), "maximum": float(max(validation_scores)),
                },
                "test_anomaly_score_summary": {
                    "count": len(test_scores), "minimum": float(min(test_scores)),
                    "median": float(np.median(test_scores)), "maximum": float(max(test_scores)),
                },
                "limitation": "Score distributions on held-out captures are descriptive only; without independent labels they are not accuracy, recall, or false-positive estimates.",
            },
            "score_type": "uncalibrated_anomaly_score",
            "threshold": anomaly_threshold,
            "explanation_method": "Absolute standardized deviation from the training baseline center; diagnostic ranking, not causal feature attribution.",
        })
    elif model_type == "RANDOM_FOREST":
        labels = sorted({str(row.get("label")) for row in rows if row.get("label")})
        y_train = [str(rows[i]["label"]) for i in train_indices]
        y_validation = [str(rows[i]["label"]) for i in validation_indices]
        y_test = [str(rows[i]["label"]) for i in test_indices]
        if len(set(y_train)) < 2:
            raise TrainingError("Capture-level training split contains fewer than two labels; supervised classification cannot train.")
        train_class_values = np.unique(np.asarray(y_train))
        computed_weights = compute_class_weight(class_weight="balanced", classes=train_class_values, y=np.asarray(y_train))
        class_weights = {str(label): float(weight) for label, weight in zip(train_class_values, computed_weights)}
        estimator = RandomForestClassifier(
            n_estimators=min(25, configuration["model_estimators"]),
            max_depth=configuration["model_max_depth"],
            class_weight=class_weights, random_state=configuration["random_seed"], n_jobs=1,
            warm_start=True,
        )
        estimator = _fit_in_chunks(estimator, x_train, np.asarray(y_train), configuration["model_estimators"], cancel_event)
        val_predictions = estimator.predict(x_validation).tolist()
        test_predictions = estimator.predict(x_test).tolist()
        evaluation = _classification_metrics(y_test, test_predictions, labels)
        validation_evaluation = _classification_metrics(y_validation, val_predictions, labels)
        test_scores = estimator.predict_proba(x_test)
        validation_scores = estimator.predict_proba(x_validation)
        evaluation["ranking_metrics"] = _ranking_metrics(y_test, [str(value) for value in estimator.classes_], test_scores)
        validation_evaluation["ranking_metrics"] = _ranking_metrics(y_validation, [str(value) for value in estimator.classes_], validation_scores)
        train_labels = sorted(set(y_train))
        test_labels = sorted(set(y_test))
        validation_labels = sorted(set(y_validation))
        observed_labels = set(labels)
        missing_train_labels = sorted(observed_labels - set(train_labels))
        missing_test_labels = sorted(observed_labels - set(test_labels))
        missing_validation_labels = sorted(observed_labels - set(validation_labels))
        validation_status = "VALIDATION_INCOMPLETE" if missing_train_labels or missing_test_labels or missing_validation_labels else "CAPTURE_HOLDOUT_EVALUATED"
        majority_class = Counter(y_train).most_common(1)[0][0]
        baseline_predictions = [majority_class] * len(y_test)
        baseline_metrics = _classification_metrics(y_test, baseline_predictions, labels)
        artifact.update({"classes": [str(label) for label in estimator.classes_], "trees": _serialize_trees(estimator.estimators_, include_class_values=True)})
        importance = {name: float(estimator.feature_importances_[i]) for i, name in enumerate(transform["feature_names"])}
        metadata.update({
            "validation_status": validation_status,
            "class_distribution": dict(Counter(str(row["label"]) for row in rows)),
            "classes_trained": [str(value) for value in estimator.classes_],
            "required_sih26145_threat_classes": ["DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING", "ENCRYPTED_TRAFFIC_ANOMALY", "RECONNAISSANCE", "DATA_EXFILTRATION"],
            "classes_not_trained": sorted({"DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING", "ENCRYPTED_TRAFFIC_ANOMALY", "RECONNAISSANCE", "DATA_EXFILTRATION"} - {str(value) for value in estimator.classes_}),
            "classes_missing_from_test": missing_test_labels,
            "classes_missing_from_train": missing_train_labels,
            "classes_missing_from_validation": missing_validation_labels,
            "evaluation": {"test": evaluation, "validation": validation_evaluation,
                           "test_capture_count": len(splits["test"]), "test_observation_count": len(test_indices),
                           "split_strategy": split_details["strategy"],
                           "baseline_comparison": {
                               "baseline": "most frequent training-split class",
                               "baseline_class": majority_class,
                               "test": baseline_metrics,
                           }},
            "score_type": "uncalibrated_raw_vote_fraction",
            "threshold": configuration["classification_minimum_raw_vote_fraction"],
            "feature_importance": importance,
            "explanation_method": "Global Random Forest impurity feature importance. It is model-wide and does not establish per-observation causation.",
        })
    else:
        raise TrainingError(f"Unsupported model type {model_type!r}.")

    metadata["artifact_format"] = artifact["format"]
    metadata["artifact_created_at"] = datetime.now(timezone.utc).isoformat()
    metadata["preprocessing_version"] = "median-imputation-missingness-mask-standardization-v1"
    metadata["training_configuration"] = {
        "random_seed": configuration["random_seed"],
        "minimum_observations": configuration["minimum_observations"],
        "maximum_training_observations": configuration["maximum_training_observations"],
        "minimum_capture_groups": configuration["minimum_capture_groups"],
        "model_estimators": configuration["model_estimators"],
        "model_max_samples": configuration["model_max_samples"],
        "model_max_depth": configuration["model_max_depth"],
        "anomaly_threshold": configuration["anomaly_threshold"],
        "classification_minimum_raw_vote_fraction": configuration["classification_minimum_raw_vote_fraction"],
    }
    return artifact, metadata
