#!/bin/sh
set -e

# Apply database migrations, seed the built-in executable KB, then start the API.
alembic upgrade head
python -m app.kb_seed
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
