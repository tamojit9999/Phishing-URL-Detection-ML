# Phishing URL Detection Using Machine Learning

## Overview
This project detects phishing URLs using machine learning. It extracts URL-based features and uses a trained LightGBM classifier to predict whether a URL is phishing or legitimate.

## Models Used
Five machine learning models were trained and evaluated:

- Random Forest
- LightGBM
- XGBoost
- Logistic Regression
- CatBoost

LightGBM was selected for the application based on its external testing performance.

## Features
The model uses 22 URL-based features, including:

- URL length
- Number of dots and subdomains
- HTTPS presence
- Suspicious words
- Special character counts
- Domain and path characteristics

## Chrome Extension
The project includes a Chrome extension that sends a URL to a local FastAPI backend and displays the prediction.

## Technologies
- Python
- Scikit-learn
- LightGBM
- XGBoost
- CatBoost
- FastAPI
- HTML, CSS and JavaScript
- Chrome Extension Manifest V3

## Running the Project

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Start the backend
```bash
uvicorn main:app --host 127.0.0.1 --port 8000
```

### 3. Open the API documentation
Visit:
`http://127.0.0.1:8000/docs`

### 4. Load the Chrome extension
1. Open `chrome://extensions/`.
2. Enable Developer mode.
3. Select Load unpacked.
4. Choose the `chrome_extension` folder.

Keep the FastAPI backend running while using the extension.

## Dataset
The project uses Dataset 2 for training and validation and the PhiUSIIL dataset for external testing. The original dataset files are not included in this repository.

## Project Structure
- `src/` – Feature extraction and prediction code
- `models/` – Trained model and selected feature files
- `chrome_extension/` – Chrome extension interface
- `results/` – Model evaluation results
- `main.py` – FastAPI backend

## Note
This is an academic project. The extension currently performs URL prediction through a locally running backend; it does not automatically block malicious websites.