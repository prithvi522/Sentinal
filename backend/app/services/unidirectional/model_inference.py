"""Safe inference for explicitly promoted, versioned JSON tree artifacts."""
from __future__ import annotations

import math
import time
from typing import Any

from app.services.unidirectional.feature_vectors import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from app.services.unidirectional.model_training import transform_one


ARTIFACT_FORMAT = "sentinel-safe-json-tree-ensemble-v1"


class ArtifactError(ValueError):
    pass


def validate_artifact(artifact: dict[str, Any], *, model_type: str, model_id: str) -> None:
    if model_type not in {"ISOLATION_FOREST", "RANDOM_FOREST"}:
        raise ArtifactError("Unsupported model type")
    if not isinstance(artifact, dict) or artifact.get("format") != ARTIFACT_FORMAT:
        raise ArtifactError("Unsupported or missing safe model artifact format")
    if artifact.get("model_type") != model_type or artifact.get("model_id") != model_id:
        raise ArtifactError("Model artifact identity does not match its registry entry")
    if artifact.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
        raise ArtifactError("Model artifact feature schema is not supported")
    if not isinstance(artifact.get("transform"), dict):
        raise ArtifactError("Model artifact transform is missing")
    trees = artifact.get("trees")
    if not isinstance(trees, list) or not trees or len(trees) > 1000:
        raise ArtifactError("Model artifact tree count is invalid")
    for tree in trees:
        if not isinstance(tree, dict):
            raise ArtifactError("Model artifact contains a malformed tree")
        left, right = tree.get("children_left"), tree.get("children_right")
        features, thresholds = tree.get("feature"), tree.get("threshold")
        if not all(isinstance(values, list) for values in (left, right, features, thresholds)):
            raise ArtifactError("Model artifact tree arrays are malformed")
        if not left or not (len(left) == len(right) == len(features) == len(thresholds)) or len(left) > 1_000_000:
            raise ArtifactError("Model artifact tree array lengths are invalid")
        if model_type == "ISOLATION_FOREST":
            if not isinstance(tree.get("n_node_samples"), list) or len(tree["n_node_samples"]) != len(left):
                raise ArtifactError("Isolation Forest leaf sample counts are malformed")
        elif not isinstance(tree.get("values"), list) or len(tree["values"]) != len(left):
            raise ArtifactError("Classifier tree class values are malformed")
    names = artifact["transform"].get("feature_names")
    if not isinstance(names, list) or not names or any(name not in FEATURE_NAMES for name in names):
        raise ArtifactError("Model artifact feature list is invalid")
    if len(names) != len(set(names)):
        raise ArtifactError("Model artifact feature list contains duplicates")
    transform = artifact["transform"]
    transform_maps = (
        "imputation_medians", "normalization_means", "normalization_scales",
        "missing_mask_means", "missing_mask_scales",
    )
    for field in transform_maps:
        values = transform.get(field)
        if not isinstance(values, dict) or set(values) != set(names):
            raise ArtifactError(f"Model artifact transform {field} does not match its feature list")
        for value in values.values():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                raise ArtifactError(f"Model artifact transform {field} contains a non-finite value")
    if any(float(value) <= 0 for value in transform["normalization_scales"].values()):
        raise ArtifactError("Model artifact normalization scales must be positive")
    if any(float(value) <= 0 for value in transform["missing_mask_scales"].values()):
        raise ArtifactError("Model artifact missing-mask scales must be positive")
    for tree in trees:
        left, right = tree["children_left"], tree["children_right"]
        features, thresholds = tree["feature"], tree["threshold"]
        for node, (left_child, right_child, feature, threshold) in enumerate(zip(left, right, features, thresholds)):
            if any(isinstance(value, bool) or not isinstance(value, int) for value in (left_child, right_child, feature)):
                raise ArtifactError("Model artifact tree contains non-integer topology data")
            if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(float(threshold)):
                raise ArtifactError("Model artifact tree contains a non-finite threshold")
            if left_child == right_child:
                if left_child != -1 or feature >= 0:
                    raise ArtifactError(f"Model artifact leaf node {node} has invalid topology")
            elif not (0 <= left_child < len(left) and 0 <= right_child < len(left)
                      and 0 <= feature < len(names)):
                raise ArtifactError(f"Model artifact decision node {node} has invalid child or feature indices")
        if model_type == "ISOLATION_FOREST":
            samples = tree["n_node_samples"]
            if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in samples):
                raise ArtifactError("Isolation Forest sample counts must be non-negative integers")
        else:
            values = tree["values"]
            classes = artifact.get("classes")
            if (not isinstance(classes, list) or not classes or len(classes) != len(set(classes))
                    or any(not isinstance(label, str) or label not in {"BENIGN", "DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING", "ENCRYPTED_TRAFFIC_ANOMALY", "RECONNAISSANCE", "DATA_EXFILTRATION"} for label in classes)):
                raise ArtifactError("Classifier class metadata is malformed")
            for node_values in values:
                if not isinstance(node_values, list) or len(node_values) != len(classes):
                    raise ArtifactError("Classifier tree node class values do not match its classes")
                if any(isinstance(value, bool) or not isinstance(value, (int, float))
                       or not math.isfinite(float(value)) or float(value) < 0 for value in node_values):
                    raise ArtifactError("Classifier tree contains invalid class counts")
    if model_type == "ISOLATION_FOREST":
        count = artifact.get("max_samples")
        if isinstance(count, bool) or not isinstance(count, int) or count < 2:
            raise ArtifactError("Isolation Forest max_samples is invalid")


def _leaf(tree: dict[str, Any], row: list[float]) -> tuple[int, int]:
    left, right = tree["children_left"], tree["children_right"]
    node = 0
    steps = 0
    while left[node] != right[node]:
        feature = int(tree["feature"][node])
        if feature < 0 or feature >= len(row):
            raise ArtifactError("Model artifact references an invalid feature index")
        node = int(left[node] if row[feature] <= float(tree["threshold"][node]) else right[node])
        steps += 1
        if node < 0 or node >= len(left) or steps > len(left):
            raise ArtifactError("Model artifact contains an invalid decision path")
    return node, steps


def _average_path_length(count: int) -> float:
    if count <= 1:
        return 0.0
    if count == 2:
        return 1.0
    # Harmonic-number approximation used by Isolation Forest's expected path length.
    return 2.0 * (math.log(count - 1) + 0.5772156649015329) - (2.0 * (count - 1) / count)


def infer(artifact: dict[str, Any], metadata: dict[str, Any], vector: dict[str, Any], configuration: dict[str, Any]) -> dict[str, Any]:
    model_type = str(metadata["model_type"])
    validate_artifact(artifact, model_type=model_type, model_id=str(metadata["model_id"]))
    started = time.perf_counter()
    row, observed_values = transform_one(vector, artifact["transform"])
    transform = artifact["transform"]
    observed = vector.get("values") or {}

    if model_type == "ISOLATION_FOREST":
        maximum_samples = int(artifact.get("max_samples") or 0)
        denominator = _average_path_length(maximum_samples)
        if denominator <= 0:
            raise ArtifactError("Isolation Forest sample count is invalid")
        path_scores: list[float] = []
        for tree in artifact["trees"]:
            leaf_index, depth = _leaf(tree, row)
            leaf_samples = int(tree["n_node_samples"][leaf_index])
            adjusted_depth = depth + _average_path_length(leaf_samples) - 1.0
            path_scores.append(2.0 ** (-adjusted_depth / denominator))
        anomaly_score = float(sum(path_scores) / len(path_scores))
        threshold = float(configuration["anomaly_threshold"])
        category_enabled = "ANOMALOUS_NETWORK_BEHAVIOR" in set(configuration.get("enabled_threat_categories") or [])
        explanation = []
        for name in transform["feature_names"]:
            value = observed.get(name)
            if value is None:
                continue
            deviation = abs((float(value) - float(transform["normalization_means"][name])) / float(transform["normalization_scales"][name]))
            explanation.append({"feature": name, "observed_value": value, "unit": vector["units"][name], "standardized_deviation_from_training_center": deviation})
        explanation.sort(key=lambda item: item["standardized_deviation_from_training_center"], reverse=True)
        result = {
            "model_type": model_type,
            "threat_class": "ANOMALOUS_NETWORK_BEHAVIOR" if anomaly_score >= threshold and category_enabled else None,
            "threshold_crossed": anomaly_score >= threshold,
            "predicted_category_enabled": category_enabled,
            "anomaly_score": anomaly_score,
            "score_type": "uncalibrated_anomaly_score",
            "score_threshold": threshold,
            "confidence_score": None,
            "confidence_status": "CALIBRATION_UNAVAILABLE",
            "explanation_method": metadata.get("explanation_method"),
            "explanation": explanation[:5],
            "explanation_limitation": "Feature deviation ranks unusual values relative to the training baseline; it is not a causal attribution and does not identify malicious intent.",
        }
    elif model_type == "RANDOM_FOREST":
        classes = [str(item) for item in artifact["classes"]]
        votes = {label: 0 for label in classes}
        for tree in artifact["trees"]:
            leaf_index, _ = _leaf(tree, row)
            counts = tree["values"][leaf_index]
            if len(counts) != len(classes):
                raise ArtifactError("Classifier leaf class count does not match its registry metadata")
            winner = classes[max(range(len(counts)), key=lambda index: float(counts[index]))]
            votes[winner] += 1
        predicted = max(classes, key=lambda label: votes[label])
        raw_vote_fraction = votes[predicted] / len(artifact["trees"])
        threshold = float(configuration["classification_minimum_raw_vote_fraction"])
        categories = set(configuration.get("enabled_threat_categories") or [])
        category_enabled = predicted == "BENIGN" or predicted in categories
        importance = metadata.get("feature_importance") or {}
        result = {
            "model_type": model_type,
            "threat_class": predicted if raw_vote_fraction >= threshold and predicted != "BENIGN" and category_enabled else None,
            "threshold_crossed": raw_vote_fraction >= threshold and predicted != "BENIGN",
            "predicted_class": predicted,
            "predicted_category_enabled": category_enabled,
            "raw_vote_fraction": raw_vote_fraction,
            "score_type": "uncalibrated_raw_vote_fraction",
            "score_threshold": threshold,
            "class_votes": votes,
            "confidence_score": None,
            "confidence_status": "CALIBRATION_UNAVAILABLE",
            "feature_importance": sorted(
                [{"feature": name, "importance": float(value)} for name, value in importance.items()],
                key=lambda item: item["importance"], reverse=True,
            )[:10],
            "explanation_method": metadata.get("explanation_method"),
            "explanation_limitation": "Feature importance is global to this model and is not a per-observation causal explanation.",
        }
    else:
        raise ArtifactError(f"Unsupported registered model type {model_type!r}")

    missing_features = [name for name in transform["feature_names"] if observed.get(name) is None]
    result.update({
        "timestamp": vector.get("timestamp"),
        "flow_id": vector.get("flow_id"), "capture_id": vector.get("capture_id"),
        "source_type": vector.get("source_type"),
        "feature_schema_version": vector.get("feature_schema_version"),
        "input_feature_schema_version": vector.get("input_feature_schema_version"),
        "model_id": metadata["model_id"], "model_version": metadata["model_version"],
        "observed_feature_values": {
            name: {"value": observed.get(name), "unit": vector["units"][name], "availability": vector["availability"][name]}
            for name in transform["feature_names"]
        },
        "missing_feature_names": missing_features,
        "dropped_all_missing_training_features": transform.get("dropped_all_missing_features", []),
        "contributing_detector_evidence": [],
        "severity": None,
        "severity_status": "NOT_CONFIGURED_FOR_AI_ASSESSMENTS",
        "incident_id": None,
        "inference_latency_ms": max(0.0, (time.perf_counter() - started) * 1000.0),
    })
    return result
