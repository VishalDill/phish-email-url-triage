from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.samples import SAMPLES
from app.schemas import AnalysisRequest, AnalysisResponse, HealthResponse, Sample
from app.services.analyzer import analyze_message
from app.storage.database import get_db
from app.storage.models import AnalysisRecord

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok")


@router.post("/api/analyze", response_model=AnalysisResponse)
def analyze(payload: AnalysisRequest, db: Session = Depends(get_db)) -> AnalysisResponse:
    response = analyze_message(payload)
    record = AnalysisRecord(
        sender=payload.sender,
        reply_to=payload.reply_to,
        subject=payload.subject,
        score=response.score,
        verdict=response.verdict,
        request_json=payload.model_dump_json(),
        response_json=response.model_dump_json(),
    )
    db.add(record)
    db.commit()
    return response


@router.get("/api/samples", response_model=list[Sample])
def samples() -> list[Sample]:
    return SAMPLES
