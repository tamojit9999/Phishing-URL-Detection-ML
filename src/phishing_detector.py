
from pathlib import Path

import joblib
import pandas as pd

from feature_extractor_final import extract_url_features

PROJECT_DIR = Path(__file__).resolve().parent.parent
MODEL_DIR = PROJECT_DIR / "models"

MODEL_PATH = MODEL_DIR / "lightgbm_22_www.pkl"
FEATURE_PATH = MODEL_DIR / "selected_22_features.pkl"

model = joblib.load(MODEL_PATH)
feature_names = joblib.load(FEATURE_PATH)


def predict_url(url: str) -> dict:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A non-empty URL is required.")

    url = url.strip()

    features = extract_url_features(
        url,
        remove_www=False
    )

    X = pd.DataFrame(
        [[features[name] for name in feature_names]],
        columns=feature_names
    )

    prediction = int(model.predict(X)[0])

    phishing_idx = list(model.classes_).index(0)

    phishing_probability = float(
        model.predict_proba(X)[0][phishing_idx]
    )

    return {
        "url": url,
        "prediction": prediction,
        "result": (
            "PHISHING" if prediction == 0
            else "LEGITIMATE"
        ),
        "phishing_probability": round(
            phishing_probability, 4
        )
    }
