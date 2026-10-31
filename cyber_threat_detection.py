import os
import pickle
import random
import time
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

DATASET_PATH = "cyber_data.csv"
MODEL_PATH = "saved_model.pkl"
LOG_FILE = "threat_logs.txt"


class ThreatLogger:
    def __init__(self, log_file: str = LOG_FILE):
        self.log_file = log_file

    def log(self, message: str):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        full_message = f"[{timestamp}] {message}"
        print(full_message)
        with open(self.log_file, "a", encoding="utf-8") as file:
            file.write(full_message + "\n")


class DataLoader:
    def __init__(self, path: str = DATASET_PATH):
        self.path = path

    def load_data(self) -> pd.DataFrame:
        if not os.path.exists(self.path):
            self._create_sample_dataset()
        data = pd.read_csv(self.path)
        logger.log("Dataset loaded successfully.")
        return data

    def _create_sample_dataset(self):
        rng = np.random.default_rng(42)
        n_rows = 500
        df = pd.DataFrame({
            "src_ip": [f"10.0.0.{rng.integers(1, 255)}" for _ in range(n_rows)],
            "protocol": rng.choice(["TCP", "UDP", "ICMP"], size=n_rows),
            "packet_size": rng.integers(40, 500, size=n_rows),
            "duration": rng.integers(1, 120, size=n_rows),
            "anomaly_score": rng.uniform(0.0, 1.0, size=n_rows),
            "label": np.zeros(n_rows, dtype=int),
        })

        suspicious = (df["packet_size"] > 350) & (df["anomaly_score"] > 0.65)
        df.loc[suspicious, "label"] = 1
        df.loc[df["protocol"] == "ICMP", "label"] = 1
        df.to_csv(self.path, index=False)
        logger.log("Generated a synthetic cyber threat dataset because no CSV was found.")


class Preprocessor:
    def __init__(self):
        self.scaler = StandardScaler()
        self.encoder = LabelEncoder()

    def clean_data(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.log("Cleaning dataset...")
        df = df.dropna().drop_duplicates().reset_index(drop=True)
        logger.log("Cleaning completed.")
        return df

    def encode_features(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.log("Encoding categorical features...")
        categorical_columns = df.select_dtypes(include=["object"]).columns.to_list()
        for column in categorical_columns:
            df[column] = self.encoder.fit_transform(df[column])
        logger.log("Encoding complete.")
        return df

    def scale_features(self, X: pd.DataFrame) -> np.ndarray:
        logger.log("Scaling feature values...")
        return self.scaler.fit_transform(X)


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


class ModelTrainer:
    def __init__(self):
        self.models = {
            "RandomForest": RandomForestClassifier(random_state=42, n_estimators=120),
            "DecisionTree": DecisionTreeClassifier(random_state=42),
            "LogisticRegression": LogisticRegression(max_iter=500, random_state=42),
        }

    def train_models(self, X_train: np.ndarray, y_train: pd.Series):
        trained_models = {}
        for name, model in self.models.items():
            logger.log(f"Training {name}...")
            model.fit(X_train, y_train)
            trained_models[name] = model
            logger.log(f"{name} training complete.")
        return trained_models


class Evaluator:
    def evaluate(self, model, X_test: np.ndarray, y_test: pd.Series):
        logger.log("Evaluating model...")
        predictions = model.predict(X_test)
        accuracy = accuracy_score(y_test, predictions)
        cm = confusion_matrix(y_test, predictions)
        report = classification_report(y_test, predictions)

        print("\nAccuracy:", accuracy)
        print("\nConfusion Matrix:\n", cm)
        print("\nClassification Report:\n", report)
        return accuracy


class ModelManager:
    def save_model(self, model):
        with open(MODEL_PATH, "wb") as handle:
            pickle.dump(model, handle)
        logger.log("Model saved successfully.")

    def load_model(self):
        with open(MODEL_PATH, "rb") as handle:
            model = pickle.load(handle)
        logger.log("Model loaded successfully.")
        return model


class AlertSystem:
    def send_alert(self, prediction):
        if prediction == 1:
            logger.log("⚠ ALERT: CYBER THREAT DETECTED!")
        else:
            logger.log("System Normal.")


class RealTimeMonitor:
    def __init__(self, model, scaler: StandardScaler):
        self.model = model
        self.scaler = scaler

    def simulate_live_data(self):
        logger.log("Starting Real-Time Monitoring...")
        feature_names = ["src_ip", "protocol", "packet_size", "duration", "anomaly_score"]

        for index in range(10):
            sample = pd.DataFrame([
                {
                    "src_ip": f"10.0.0.{random.randint(1, 255)}",
                    "protocol": random.choice(["TCP", "UDP", "ICMP"]),
                    "packet_size": random.randint(40, 500),
                    "duration": random.randint(1, 120),
                    "anomaly_score": round(random.uniform(0.0, 1.0), 3),
                }
            ])

            encoded_sample = sample.copy()
            encoded_sample["protocol"] = LabelEncoder().fit_transform(encoded_sample["protocol"])
            encoded_sample["src_ip"] = LabelEncoder().fit_transform(encoded_sample["src_ip"])

            scaled_sample = self.scaler.transform(encoded_sample[feature_names])
            prediction = self.model.predict(scaled_sample)[0]
            print(f"Packet {index + 1}: Prediction={prediction}")

            if prediction == 1:
                logger.log("Threat Found in Live Packet")
            time.sleep(0.5)


logger = ThreatLogger()


def main():
    loader = DataLoader(DATASET_PATH)
    data = loader.load_data()

    prep = Preprocessor()
    data = prep.clean_data(data)
    data = prep.encode_features(data)

    vis = Visualizer()
    vis.plot_distribution(data)
    vis.plot_correlation(data)

    X = data.drop(columns=["label"])
    y = data["label"]
    X_scaled = prep.scale_features(X)

    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y,
    )

    trainer = ModelTrainer()
    trained_models = trainer.train_models(X_train, y_train)

    evaluator = Evaluator()
    best_model = None
    best_accuracy = 0.0

    for name, model in trained_models.items():
        print(f"\n===== {name} =====")
        accuracy = evaluator.evaluate(model, X_test, y_test)
        if accuracy > best_accuracy:
            best_accuracy = accuracy
            best_model = model

    logger.log(f"Best Model Accuracy: {best_accuracy:.4f}")

    manager = ModelManager()
    manager.save_model(best_model)

    alert = AlertSystem()
    sample_prediction = best_model.predict([X_test[0]])[0]
    alert.send_alert(sample_prediction)

    monitor = RealTimeMonitor(best_model, prep.scaler)
    monitor.simulate_live_data()


if __name__ == "__main__":
    main()
