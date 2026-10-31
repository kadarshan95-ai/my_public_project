import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

from app.logger import logger


class Preprocessor:
    def __init__(self):
        self.scaler = StandardScaler()
        self.encoders: dict[str, LabelEncoder] = {}
        self.categorical_columns: list[str] = []

    def clean_data(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.log("Cleaning dataset...")
        df = df.dropna().drop_duplicates().reset_index(drop=True)
        logger.log("Cleaning completed.")
        return df

    def encode_features(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.log("Encoding categorical features...")
        self.categorical_columns = df.select_dtypes(include=["object"]).columns.to_list()

        for column in self.categorical_columns:
            encoder = LabelEncoder()
            df[column] = encoder.fit_transform(df[column])
            self.encoders[column] = encoder

        logger.log("Encoding complete.")
        return df

    def transform_categorical(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.log("Transforming categorical values for live data...")
        df = df.copy()
        for column in self.categorical_columns:
            if column in df.columns:
                encoder = self.encoders[column]
                mapping = {label: idx for idx, label in enumerate(encoder.classes_)}
                df[column] = df[column].astype(str).map(mapping)
                df[column] = df[column].fillna(0).astype(int)
        return df

    def scale_features(self, X: pd.DataFrame, fit: bool = True) -> np.ndarray:
        logger.log("Scaling feature values...")
        if fit:
            return self.scaler.fit_transform(X)
        return self.scaler.transform(X)
