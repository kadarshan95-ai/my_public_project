import os

import numpy as np
import pandas as pd

from app.config import DATASET_PATH
from app.logger import logger


class DataLoader:
    def __init__(self, path: str = DATASET_PATH):
        self.path = path
        self.source = "Unknown"

    def dataset_exists(self) -> bool:
        return os.path.exists(self.path)

    def load_data(self) -> pd.DataFrame:
        if os.path.exists(self.path):
            self.source = "Real CSV dataset"
        else:
            self.source = "Generated synthetic dataset"
            self._create_sample_dataset()

        data = pd.read_csv(self.path)
        data = self._ensure_packet_direction(data)
        logger.log("Dataset loaded successfully.")
        return data

    def _create_sample_dataset(self):
        rng = np.random.default_rng(42)
        rows = 500
        df = pd.DataFrame({
            "src_ip": [f"10.0.0.{rng.integers(1, 255)}" for _ in range(rows)],
            "protocol": rng.choice(["TCP", "UDP", "ICMP"], size=rows),
            "packet_size": rng.integers(40, 500, size=rows),
            "duration": rng.integers(1, 120, size=rows),
            "anomaly_score": rng.uniform(0.0, 1.0, size=rows),
            "label": np.zeros(rows, dtype=int),
        })
        df["packet_direction"] = rng.choice(["forward", "backward"], size=rows, p=[0.7, 0.3])

        suspicious = (
            (df["packet_size"] > 350) &
            (df["anomaly_score"] > 0.65)
        ) | (df["packet_direction"] == "backward")

        df.loc[suspicious, "label"] = 1
        df.loc[df["protocol"] == "ICMP", "label"] = 1
        df.to_csv(self.path, index=False)
        logger.log("Generated a synthetic cyber threat dataset because no CSV was found.")

    def _ensure_packet_direction(self, df: pd.DataFrame) -> pd.DataFrame:
        if "packet_direction" not in df.columns:
            logger.log("Adding packet_direction column to existing dataset.")
            rng = np.random.default_rng(42)
            df["packet_direction"] = rng.choice(["forward", "backward"], size=len(df), p=[0.7, 0.3])
            if "label" in df.columns:
                suspicious = (
                    (df.get("packet_size", 0) > 350) &
                    (df.get("anomaly_score", 0) > 0.65)
                ) | (df["packet_direction"] == "backward")
                df.loc[suspicious, "label"] = 1
            df.to_csv(self.path, index=False)
        return df
