"""Reproducible, capture-group-aware training and safe JSON artifact encoding."""
from __future__ import annotations

import math
import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.utils.class_weight import compute_class_weight

from app.services.unidirectional.feature_vectors import FEATURE_NAMES, FEATURE_SCHEMA_VERSION


class TrainingError(ValueError):
    pass


class TrainingCancelled(RuntimeError):
    pass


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
    per_class = {
        label: {"precision": float(precision[i]), "recall": float(recall[i]), "f1": float(f1[i]), "support": int(support[i])}
        for i, label in enumerate(labels)
    }
    false_positive_rates: list[float] = []
    false_negative_rates: list[float] = []
    for index in range(len(labels)):
        tp = int(matrix[index, index])
        fn = int(matrix[index, :].sum() - tp)
        fp = int(matrix[:, index].sum() - tp)
        tn = int(matrix.sum() - tp - fn - fp)
        false_positive_rates.append(fp / (fp + tn) if fp + tn else 0.0)
        false_negative_rates.append(fn / (fn + tp) if fn + tp else 0.0)
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision_macro": float(np.mean(precision)), "recall_macro": float(np.mean(recall)),
        "f1_macro": float(np.mean(f1)), "per_class": per_class,
        "confusion_matrix": {"labels": labels, "values": matrix.tolist()},
        "false_positive_rate_macro": float(np.mean(false_positive_rates)),
        "false_negative_rate_macro": float(np.mean(false_negative_rates)),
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
    metadata: dict[str, Any] = {
        "model_id": model_id, "model_type": model_type, "model_version": requested_model_version or f"{model_type.lower()}-{trained_at.replace(':', '').replace('-', '')}",
        "dataset_version": dataset_version, "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "input_feature_schema_version": "1.0", "trained_at": trained_at,
        "training_data": {"observations": len(rows), "features": len(transform["feature_names"]), "feature_names": transform["feature_names"],
                          "capture_count": len(splits["train"]), "capture_ids_by_split": splits,
                          "record_count_by_split": {"train": len(train_indices), "validation": len(validation_indices), "test": len(test_indices)},
                          "capture_overlap": False},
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
        missing_test_labels = sorted(set(train_labels) - set(test_labels))
        validation_status = "VALIDATION_INCOMPLETE" if missing_test_labels else "CAPTURE_HOLDOUT_EVALUATED"
        artifact.update({"classes": [str(label) for label in estimator.classes_], "trees": _serialize_trees(estimator.estimators_, include_class_values=True)})
        importance = {name: float(estimator.feature_importances_[i]) for i, name in enumerate(transform["feature_names"])}
        metadata.update({
            "validation_status": validation_status,
            "class_distribution": dict(Counter(str(row["label"]) for row in rows)),
            "classes_trained": [str(value) for value in estimator.classes_],
            "required_sih26145_threat_classes": ["DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING", "ENCRYPTED_TRAFFIC_ANOMALY", "RECONNAISSANCE", "DATA_EXFILTRATION"],
            "classes_not_trained": sorted({"DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING", "ENCRYPTED_TRAFFIC_ANOMALY", "RECONNAISSANCE", "DATA_EXFILTRATION"} - {str(value) for value in estimator.classes_}),
            "classes_missing_from_test": missing_test_labels,
            "evaluation": {"test": evaluation, "validation": validation_evaluation,
                           "test_capture_count": len(splits["test"]), "test_observation_count": len(test_indices),
                           "split_strategy": "deterministic capture-level train/validation/test split"},
            "score_type": "uncalibrated_raw_vote_fraction",
            "threshold": configuration["classification_minimum_raw_vote_fraction"],
            "feature_importance": importance,
            "explanation_method": "Global Random Forest impurity feature importance. It is model-wide and does not establish per-observation causation.",
        })
    else:
        raise TrainingError(f"Unsupported model type {model_type!r}.")

    metadata["artifact_format"] = artifact["format"]
    metadata["artifact_created_at"] = datetime.now(timezone.utc).isoformat()
    return artifact, metadata
