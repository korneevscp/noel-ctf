FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATA_DIR=/data TRUST_PROXY=1

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt && useradd -m ctf && mkdir -p /data && chown ctf /data

COPY --chown=ctf . .

USER ctf

EXPOSE 8000

CMD ["sh", "-c", "gunicorn -w 2 --threads 4 -b 0.0.0.0:${PORT:-8000} app:app"]
