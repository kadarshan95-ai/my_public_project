import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

from app.logger import logger


class Visualizer:
    def plot_distribution(self, df: pd.DataFrame):
        logger.log("Generating class distribution plot...")
        sns.countplot(x="label", data=df)
        plt.title("Threat Distribution")
        plt.tight_layout()
        plt.savefig("threat_distribution.png")
        plt.close()

    def plot_correlation(self, df: pd.DataFrame):
        logger.log("Generating correlation heatmap...")
        plt.figure(figsize=(12, 8))
        sns.heatmap(df.corr(numeric_only=True), cmap="coolwarm")
        plt.tight_layout()
        plt.savefig("threat_correlation.png")
        plt.close()

    def plot_confusion_matrix(self, y_true, y_pred, filename: str = "confusion_matrix.png"):
        logger.log("Generating confusion matrix plot...")
        from sklearn.metrics import confusion_matrix

        cm = confusion_matrix(y_true, y_pred)
        plt.figure(figsize=(6, 5))
        sns.heatmap(cm, annot=True, fmt="d", cmap="Blues")
        plt.title("Confusion Matrix")
        plt.xlabel("Predicted")
        plt.ylabel("Actual")
        plt.tight_layout()
        plt.savefig(filename)
        plt.close()

    def plot_feature_importance(self, feature_names, importances, filename: str = "feature_importance.png", top_n: int = 12):
        logger.log("Generating feature importance plot...")
        try:
            importances = list(importances)
        except Exception:
            importances = list(importances.flatten())

        pairs = list(zip(feature_names, importances))
        pairs.sort(key=lambda x: abs(x[1]), reverse=True)
        top = pairs[:top_n]
        names = [p[0] for p in top][::-1]
        vals = [p[1] for p in top][::-1]

        plt.figure(figsize=(8, max(4, 0.4 * len(names))))
        sns.barplot(x=vals, y=names)
        plt.title("Feature Importance")
        plt.tight_layout()
        plt.savefig(filename)
        plt.close()
