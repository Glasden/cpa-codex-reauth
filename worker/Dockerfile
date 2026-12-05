FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    WORKER_HOST=127.0.0.1 \
    WORKER_PORT=18319

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt

COPY vendor/ /app/vendor/
COPY totp.py formats.py reauth_runner.py server.py /app/

RUN useradd --uid 10001 --create-home appuser \
    && chown -R appuser:appuser /app

USER appuser

CMD ["sh", "-c", "exec uvicorn server:app --host \"${WORKER_HOST}\" --port \"${WORKER_PORT}\" --workers 1 --no-access-log"]
