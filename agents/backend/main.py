
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from agents.pipeline import run_maatds_pipeline


app = FastAPI(
    title="MAATDS API",
    description="Multi-Agent AI Threat Detection System",
    version="1.0.0"
)


class AlertRequest(BaseModel):
    alert: dict


@app.get("/")
def home():
    return {
        "message": "MAATDS Backend is running",
        "status": "active"
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "system": "MAATDS"
    }


@app.post("/api/analyze")
def analyze_alert(request: AlertRequest):

    try:
        result = run_maatds_pipeline(request.alert)

        return result

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )
