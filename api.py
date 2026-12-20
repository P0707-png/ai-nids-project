import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException

app = FastAPI(title="NIDS API")

# Load the model and the exact column list used during training
model = joblib.load("nids_model.pkl")
feature_columns = pd.read_csv("feature_columns.csv")["0"].tolist()

CATEGORICAL = ["protocol_type", "service", "flag"]


def prepare(records):
    df = pd.DataFrame(records)
    # Same encoding as the training notebook, then match the training columns
    df = pd.get_dummies(df, columns=[c for c in CATEGORICAL if c in df.columns])
    return df.reindex(columns=feature_columns, fill_value=0).astype(float)


@app.get("/")
def home():
    return {"status": "running", "features": len(feature_columns)}


@app.post("/predict")
def predict(records: list[dict]):
    if not records:
        raise HTTPException(status_code=400, detail="No records sent")
    if len(records) > 5000:
        raise HTTPException(status_code=400, detail="Send at most 5000 records")
    X = prepare(records)
    preds = model.predict(X)
    conf = model.predict_proba(X).max(axis=1)
    return {
        "predictions": [
            {"verdict": "attack" if p == 1 else "normal", "confidence": round(float(c), 4)}
            for p, c in zip(preds, conf)
        ]
    }
