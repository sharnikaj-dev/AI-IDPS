"""
Offline training and evaluation script for AI-IDPS.

Pipeline (no data leakage):

1. Load and clean data/KDDTrain.txt and map raw attack names to five families.
2. Stratified 80/20 split of the training file.
3. Fit categorical encoders and StandardScaler on the 80% split only.
4. Train Decision Tree, Random Forest (balanced) and XGBoost.
5. Evaluate all three on the untouched 20% holdout split.
6. Evaluate all three again on the independent data/KDDTest.txt file using the
   exact same fitted preprocessor (never refitted on the test data).
7. Save the Random Forest bundle, metrics JSON and PNG charts.

The deployed detector always uses Random Forest. No metric is hard-coded or
adjusted; every number written to metrics.json comes from the evaluations.
"""

import json
import os
import sys
from datetime import datetime

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from ml.preprocess import CLASS_ORDER, fit_preprocessor, load_dataset, transform_features

TRAIN_PATH = os.path.join(ROOT_DIR, "data", "KDDTrain.txt")
INDEPENDENT_TEST_PATH = os.path.join(ROOT_DIR, "data", "KDDTest.txt")
MODEL_PATH = os.path.join(ROOT_DIR, "models", "model.pkl")
PREP_PATH = os.path.join(ROOT_DIR, "models", "preprocessor.pkl")
METRICS_PATH = os.path.join(ROOT_DIR, "models", "metrics.json")
CHARTS_DIR = os.path.join(ROOT_DIR, "static", "charts")

CLASS_ORDER = list(CLASS_ORDER)
LABEL_TO_INDEX = {label: index for index, label in enumerate(CLASS_ORDER)}
LABEL_INDICES = list(range(len(CLASS_ORDER)))
NORMAL_INDEX = CLASS_ORDER.index("Normal")


def encode_labels(labels):
    """Map family names to fixed indices shared by all models and artifacts."""
    unknown = sorted({str(label) for label in labels} - set(LABEL_TO_INDEX))
    if unknown:
        raise ValueError(f"Unmapped traffic class labels: {unknown}")
    return np.array([LABEL_TO_INDEX[str(label)] for label in labels], dtype=int)


def compute_false_positive_rate(y_true, y_pred):
    """Fraction of genuinely Normal records predicted as an attack family."""
    normal_mask = y_true == NORMAL_INDEX
    false_positives = int(np.sum(normal_mask & (y_pred != NORMAL_INDEX)))
    true_negatives = int(np.sum(normal_mask & (y_pred == NORMAL_INDEX)))
    denominator = false_positives + true_negatives
    return false_positives / denominator if denominator else 0.0


def evaluate_predictions(y_true, y_pred):
    """Compute all reported metrics from actual predictions; nothing is faked."""
    accuracy = float(accuracy_score(y_true, y_pred))
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=LABEL_INDICES, average="weighted", zero_division=0
    )
    report = classification_report(
        y_true,
        y_pred,
        labels=LABEL_INDICES,
        target_names=CLASS_ORDER,
        output_dict=True,
        zero_division=0,
    )
    per_class = {}
    for label in CLASS_ORDER:
        entry = report[label]
        per_class[label] = {
            "precision": round(float(entry["precision"]), 4),
            "recall": round(float(entry["recall"]), 4),
            "f1_score": round(float(entry["f1-score"]), 4),
            "support": int(entry["support"]),
        }
    cm = confusion_matrix(y_true, y_pred, labels=LABEL_INDICES)
    return {
        "accuracy": round(accuracy, 6),
        "precision": round(float(precision), 6),
        "recall": round(float(recall), 6),
        "f1_score": round(float(f1), 6),
        "false_positive_rate": round(compute_false_positive_rate(y_true, y_pred), 6),
        "per_class": per_class,
        "confusion_matrix": cm,
        "records": int(len(y_true)),
    }


def _dynamic_ylim(values):
    """Choose honest axis limits for scores that may be above or below 90%."""
    low = max(0.0, float(np.min(values)) - 5.0)
    high = min(100.5, float(np.max(values)) + 2.0)
    if high <= low:
        low, high = max(0.0, low - 1.0), min(100.5, high + 1.0)
    return low, high


def _comparison_chart(ax, model_results, title):
    names = [m["algorithm"] for m in model_results]
    accuracies = [m["accuracy"] * 100 for m in model_results]
    f1_scores = [m["f1_score"] * 100 for m in model_results]
    x = np.arange(len(names))
    width = 0.34
    bars_accuracy = ax.bar(x - width / 2, accuracies, width, label="Accuracy (%)", color="#38bdf8")
    bars_f1 = ax.bar(x + width / 2, f1_scores, width, label="Weighted F1 (%)", color="#22c55e")
    ax.set_title(title, fontsize=13, fontweight="bold", pad=12)
    ax.set_xticks(x)
    ax.set_xticklabels(names)
    ax.set_ylim(*_dynamic_ylim(accuracies + f1_scores))
    ax.set_ylabel("Score (%)")
    ax.legend()
    ax.grid(axis="y", alpha=0.2)
    for bar in list(bars_accuracy) + list(bars_f1):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{bar.get_height():.2f}%",
            ha="center",
            va="bottom",
            fontsize=8.5,
        )


def save_charts(class_counts, model_results, independent_results, cm, rf_model, feature_names):
    """Generate the evaluation PNG charts used by the Model Performance page."""
    os.makedirs(CHARTS_DIR, exist_ok=True)
    plt.style.use("default")
    fig_bg = "#fafbff"
    ax_bg = "#ffffff"
    text_color = "#1e293b"

    # 1. Class distribution of the cleaned training file
    fig, ax = plt.subplots(figsize=(8, 4.8))
    labels = [label for label in CLASS_ORDER if label in class_counts]
    counts = [class_counts[label] for label in labels]
    colors = ["#22c55e", "#ef4444", "#f59e0b", "#38bdf8", "#a855f7"]
    bars = ax.bar(labels, counts, color=colors[: len(labels)], edgecolor="#1e293b")
    ax.set_title("NSL-KDD Training Class Distribution", fontsize=13, fontweight="bold", pad=12)
    ax.set_ylabel("Number of Records")
    ax.grid(axis="y", alpha=0.2)
    for bar, count in zip(bars, counts):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{count:,}",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, "class_distribution.png"), dpi=140, facecolor=fig_bg)
    plt.close(fig)

    # 2. Holdout model comparison
    fig, ax = plt.subplots(figsize=(8, 4.8))
    _comparison_chart(ax, model_results, "Model Comparison - Holdout Split")
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, "model_comparison.png"), dpi=140, facecolor=fig_bg)
    plt.close(fig)

    # 3. Independent NSL-KDD test-set comparison
    fig, ax = plt.subplots(figsize=(8, 4.8))
    _comparison_chart(ax, independent_results, "Model Comparison - Independent NSL-KDD Test Set")
    plt.tight_layout()
    plt.savefig(
        os.path.join(CHARTS_DIR, "independent_test_comparison.png"),
        dpi=140,
        facecolor="#0f172a",
    )
    plt.close(fig)

    # 4. Random Forest confusion matrix on the holdout split
    fig, ax = plt.subplots(figsize=(7.2, 5.8))
    image = ax.imshow(cm, interpolation="nearest", cmap="Blues")
    ax.figure.colorbar(image, ax=ax)
    ax.set(
        xticks=np.arange(len(CLASS_ORDER)),
        yticks=np.arange(len(CLASS_ORDER)),
        xticklabels=CLASS_ORDER,
        yticklabels=CLASS_ORDER,
        title="Random Forest Confusion Matrix (Holdout)",
        ylabel="Actual Class",
        xlabel="Predicted Class",
    )
    threshold = cm.max() / 2.0 if cm.size else 0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(
                j,
                i,
                format(cm[i, j], "d"),
                ha="center",
                va="center",
                color="white" if cm[i, j] > threshold else "#0f172a",
                fontsize=9.5,
                fontweight="bold",
            )
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, "confusion_matrix.png"), dpi=140, facecolor=fig_bg)
    plt.close(fig)

    # 5. Top 10 Random Forest features (descending importance)
    importances = np.asarray(rf_model.feature_importances_, dtype=float)
    top_indices = np.argsort(importances)[::-1][:10][::-1]
    top_names = [feature_names[i] for i in top_indices]
    top_values = [importances[i] for i in top_indices]
    fig, ax = plt.subplots(figsize=(8.5, 5.0))
    bars = ax.barh(top_names, top_values, color="#38bdf8", edgecolor="#1e293b")
    ax.set_title("Top 10 Important Features (Random Forest)", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Importance Score")
    ax.grid(axis="x", alpha=0.2)
    for bar, value in zip(bars, top_values):
        ax.text(
            value + 0.002,
            bar.get_y() + bar.get_height() / 2,
            f"{value:.4f}",
            va="center",
            fontsize=8.5,
        )
    plt.tight_layout()
    plt.savefig(os.path.join(CHARTS_DIR, "feature_importance.png"), dpi=140, facecolor=fig_bg)
    plt.close(fig)


def _summary_rows(results_by_model):
    rows = []
    for algorithm, result in results_by_model.items():
        rows.append(
            {
                "algorithm": algorithm,
                "accuracy": result["accuracy"],
                "precision": result["precision"],
                "recall": result["recall"],
                "f1_score": result["f1_score"],
                "false_positive_rate": result["false_positive_rate"],
            }
        )
    return rows


def train_and_evaluate():
    print("Loading training dataset:", TRAIN_PATH)
    training_df = load_dataset(TRAIN_PATH)
    print(f"Cleaned training records: {len(training_df)}")
    class_counts = training_df["label"].value_counts().to_dict()

    # Split before fitting any preprocessing artifact.
    df_train, df_holdout = train_test_split(
        training_df, test_size=0.2, stratify=training_df["label"], random_state=42
    )
    X_train, y_train_labels, prep = fit_preprocessor(df_train, save_path=PREP_PATH)
    X_holdout = transform_features(df_holdout, prep)
    y_holdout = encode_labels(df_holdout["label"])
    y_train = encode_labels(y_train_labels)

    print("Loading independent NSL-KDD test dataset:", INDEPENDENT_TEST_PATH)
    independent_df = load_dataset(INDEPENDENT_TEST_PATH)
    X_independent = transform_features(independent_df, prep)
    y_independent = encode_labels(independent_df["label"])
    print(f"Independent test records: {len(independent_df)}")

    models = {
        "Decision Tree": DecisionTreeClassifier(class_weight="balanced", random_state=42),
        "Random Forest": RandomForestClassifier(
            n_estimators=100, class_weight="balanced", n_jobs=-1, random_state=42
        ),
        "XGBoost": XGBClassifier(
            n_estimators=100,
            max_depth=6,
            learning_rate=0.1,
            eval_metric="mlogloss",
            n_jobs=-1,
            random_state=42,
        ),
    }

    holdout_results = {}
    independent_results = {}
    for name, classifier in models.items():
        classifier.fit(X_train, y_train)
        holdout_pred = classifier.predict(X_holdout)
        holdout_results[name] = evaluate_predictions(y_holdout, holdout_pred)

        independent_pred = classifier.predict(X_independent)
        independent_results[name] = evaluate_predictions(y_independent, independent_pred)

        print(
            f"{name}: holdout accuracy={holdout_results[name]['accuracy']:.6f} "
            f"f1={holdout_results[name]['f1_score']:.6f} "
            f"fpr={holdout_results[name]['false_positive_rate']:.6f} | "
            f"independent accuracy={independent_results[name]['accuracy']:.6f} "
            f"f1={independent_results[name]['f1_score']:.6f} "
            f"fpr={independent_results[name]['false_positive_rate']:.6f}"
        )

    rf_model = models["Random Forest"]
    rf_holdout = holdout_results["Random Forest"]
    print("\nRandom Forest classification report (holdout split):")
    print(
        classification_report(
            y_holdout,
            rf_model.predict(X_holdout),
            labels=LABEL_INDICES,
            target_names=CLASS_ORDER,
            zero_division=0,
        )
    )
    print("Random Forest confusion matrix (holdout split):")
    print(rf_holdout["confusion_matrix"])

    feature_names = list(prep["columns"])
    importances = np.asarray(rf_model.feature_importances_, dtype=float)
    top_indices = np.argsort(importances)[::-1][:10]
    top_features = [
        {"feature": feature_names[i], "importance": round(float(importances[i]), 5)}
        for i in top_indices
    ]

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(
        {"model": rf_model, "labels": CLASS_ORDER, "feature_names": feature_names},
        MODEL_PATH,
    )
    print(f"\nSaved Random Forest model to {MODEL_PATH}")

    metrics_payload = {
        "selected_model": "Random Forest",
        "trained_on": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "train_records": int(len(df_train)),
        "test_records": int(len(df_holdout)),
        "total_clean_records": int(len(training_df)),
        "class_distribution": {key: int(value) for key, value in class_counts.items()},
        "evaluation_notes": (
            "Holdout metrics use a stratified 20% split of KDDTrain.txt. "
            "Independent metrics use all of KDDTest.txt with preprocessing fitted "
            "only on the KDDTrain.txt training split."
        ),
        "labels": CLASS_ORDER,
        # Top-level keys are retained for backwards compatibility with the UI.
        "models": _summary_rows(holdout_results),
        "random_forest_per_class": rf_holdout["per_class"],
        "confusion_matrix": rf_holdout["confusion_matrix"].tolist(),
        "top_features": top_features,
        "independent_test": {
            "source": "data/KDDTest.txt",
            "records": int(len(independent_df)),
            "models": _summary_rows(independent_results),
            "labels": CLASS_ORDER,
            "random_forest_per_class": independent_results["Random Forest"]["per_class"],
            "confusion_matrix": independent_results["Random Forest"]["confusion_matrix"].tolist(),
        },
    }
    with open(METRICS_PATH, "w", encoding="utf-8") as handle:
        json.dump(metrics_payload, handle, indent=2)
    print(f"Saved metrics to {METRICS_PATH}")

    save_charts(
        class_counts,
        metrics_payload["models"],
        metrics_payload["independent_test"]["models"],
        rf_holdout["confusion_matrix"],
        rf_model,
        feature_names,
    )
    print(f"Saved PNG charts to {CHARTS_DIR}")
    return metrics_payload


if __name__ == "__main__":
    train_and_evaluate()
