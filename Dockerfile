# syntax=docker/dockerfile:1
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 ELECTION_DATA_DIR=/data
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py audit.py crypto_utils.py db.py voting.py ./
COPY templates ./templates
COPY static ./static
RUN useradd --system --uid 10001 --create-home election && mkdir -p /data && chown -R election:election /data /app
USER election
EXPOSE 8000
CMD ["gunicorn", "--workers", "2", "--threads", "2", "--timeout", "60", "--bind", "0.0.0.0:8000", "app:create_app()"]
