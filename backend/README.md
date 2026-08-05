# IOC Workbench — Backend

FastAPI backend for an IOC workbench (cybersecurity analysts).

## Stack
FastAPI · PostgreSQL · SQLAlchemy 2.0 · Alembic · JWT auth · Pydantic v2

## Setup

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # macOS/Linux
pip install -r requirements.txt

cp .env.example .env          # then edit values (set a strong JWT_SECRET)
```

Create the database (PostgreSQL must be running):

```bash
createdb ioc_workbench
```

## Migrations

```bash
alembic revision --autogenerate -m "init"
alembic upgrade head
```

## Run

```bash
uvicorn app.main:app --reload
```

API docs: http://localhost:8000/docs · Health: http://localhost:8000/health

## Endpoints
- `GET  /health`
- `POST /auth/register` — creates a user + organization (owner membership)
- `POST /auth/login` — OAuth2 password form, returns a JWT bearer token
