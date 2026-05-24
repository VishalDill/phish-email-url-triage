from app.api.routes import analyze, health, samples
from app.schemas import AnalysisRequest
from app.storage.database import SessionLocal, init_db


def test_health():
    assert health().model_dump() == {"status": "ok"}


def test_analyze_endpoint_contract():
    init_db()
    db = SessionLocal()
    try:
        data = analyze(
            AnalysisRequest(
                subject="Urgent password reset",
                body="Verify your password at http://192.0.2.1/login",
            ),
            db=db,
        )
    finally:
        db.close()

    assert data.score >= 30
    assert data.verdict in {"suspicious", "likely phishing"}


def test_samples_endpoint():
    assert len(samples()) >= 2
