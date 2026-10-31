from app.config import DATASET_PATH
from app.data_loader import DataLoader
from app.logger import logger
from app.models import AlertSystem, Evaluator, ModelManager, ModelTrainer, RealTimeMonitor, train_test_split_data
from app.preprocessor import Preprocessor
from app.visualizer import Visualizer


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
    X_scaled = prep.scale_features(X, fit=True)
    feature_columns = X.columns.to_list()

    X_train, X_test, y_train, y_test = train_test_split_data(X_scaled, y)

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

    monitor = RealTimeMonitor(best_model, prep, feature_columns)
    monitor.simulate_live_data()


if __name__ == "__main__":
    main()
