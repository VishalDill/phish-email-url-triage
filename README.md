# Phishing Email & URL Triage

Production-quality MVP for offline, deterministic phishing triage. Users paste suspicious headers, sender/reply-to details, subject, body text, and URLs, then receive an explainable risk score, verdict, findings, extracted indicators, and recommended next steps.

This app uses local heuristics only. It does not make AI, ML, threat-intelligence, DNS, WHOIS, or URL-expansion calls.

## Architecture

- `backend/`: FastAPI REST API with Pydantic schemas, parser modules, detector modules, deterministic scoring, and SQLite persistence through SQLAlchemy.
- `frontend/`: Next.js, TypeScript, and Tailwind single-screen triage UI.
- `samples/`: example benign and malicious request payloads.
- `docker-compose.yml`: runs the backend on `8000`, frontend on `3000`, and stores SQLite data in a Docker volume.

Main API endpoints:

- `GET /health`
- `GET /api/samples`
- `POST /api/analyze`

The analysis pipeline parses headers and URLs, extracts authentication results, applies rule-based detectors, sums weighted findings, caps the score at `100`, and maps the result to:

- `0-29`: low risk
- `30-69`: suspicious
- `70-100`: likely phishing

## Run With Docker

```bash
docker compose up --build
```

Then open:

- Frontend: `http://localhost:3000`
- Backend health: `http://localhost:8000/health`

## Run Locally

Backend:

```bash
cd backend
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --reload
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

The frontend defaults to `http://localhost:8000`. Override with:

```bash
NEXT_PUBLIC_API_BASE_URL=http://localhost:8000 npm run dev
```

## Tests

Backend:

```bash
cd backend
.venv/bin/pytest
```

Frontend:

```bash
cd frontend
npm test
```

## Example API Request

```bash
curl -X POST http://localhost:8000/api/analyze \
  -H 'Content-Type: application/json' \
  -d @samples/malicious.json
```

## Detection Rules

Implemented MVP checks include:

- sender vs reply-to mismatch
- punycode and IDN indicators
- raw IP URLs
- shortened URLs
- suspicious TLDs
- typo-squatting and brand lookalike heuristics
- urgency and credential theft language
- suspicious attachment language
- SPF/DKIM/DMARC failures from `Authentication-Results`
- suspicious domain formatting and lookalike patterns

## What Remains For v2

- Optional safe URL expansion in a sandboxed worker.
- DNS, WHOIS age, certificate, and passive threat-intelligence enrichment.
- File attachment metadata triage.
- User accounts, case history, comments, and exportable reports.
- Admin-tunable scoring weights and organization-specific allowlists.
- More robust registered-domain parsing with a public suffix list.
