
import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from urllib.parse import urlsplit

PROJECT_DIR = Path(__file__).resolve().parent
SRC_DIR = PROJECT_DIR / "src"

sys.path.insert(0, str(SRC_DIR))

from phishing_detector import predict_url

app = FastAPI(
    title="Phishing URL Detection API",
    description="URL phishing detection using LightGBM and 22 features",
    version="1.0.0"
)


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=8192)


@app.get("/health")
def health_check():
    return {
        "status": "running",
        "model": "LightGBM",
        "features": 22
    }


@app.post("/predict")
def predict(request: URLRequest):

    url = request.url.strip()

    try:
        parsed = urlsplit(url)

        if (
            parsed.scheme.lower() not in ("http", "https")
            or not parsed.hostname
        ):
            raise ValueError(
                "A valid HTTP or HTTPS URL is required."
            )

        result = predict_url(url)

        return result

    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e)
        )
