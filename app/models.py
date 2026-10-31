import pickle
import random
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from app.config import MODEL_PATH
from app.logger import logger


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
    def __init__(self, model, preprocessor: "Preprocessor", feature_columns: list[str]):
        self.model = model
        self.preprocessor = preprocessor
        self.feature_columns = feature_columns

    def simulate_live_data(self):
        logger.log("Starting Real-Time Monitoring...")
        try:
            for index in range(10):
                sample = pd.DataFrame([
                    {
                        "src_ip": f"10.0.0.{random.randint(1, 255)}",
                        "protocol": random.choice(["TCP", "UDP", "ICMP"]),
                        "packet_size": random.randint(40, 500),
                        "duration": random.randint(1, 120),
                        "anomaly_score": round(random.uniform(0.0, 1.0), 3),
                        "packet_direction": random.choice(["forward", "backward"]),
                    }
                ])

                encoded_sample = self.preprocessor.transform_categorical(sample)
                scaled_sample = self.preprocessor.scaler.transform(encoded_sample[self.feature_columns])
                prediction = self.model.predict(scaled_sample)[0]
                print(f"Packet {index + 1}: Prediction={prediction}")

                if prediction == 1:
                    logger.log("Threat Found in Live Packet")
                time.sleep(0.5)
        except KeyboardInterrupt:
            logger.log("Real-Time Monitoring interrupted by user.")
            print("Monitoring stopped.")


def train_test_split_data(X_scaled, y):
    return train_test_split(X_scaled, y, test_size=0.2, random_state=42, stratify=y)
