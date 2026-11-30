# Dockerfile multi-stage. Rebuild and rescan dependency/image CVEs regularly.
FROM python:3.12-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATABASE_PATH=/data/helpdesk.sqlite3
WORKDIR /opt/helpdesk
COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt && rm -rf /wheels
RUN groupadd --gid 10001 helpdesk && useradd --uid 10001 --gid 10001 --no-create-home helpdesk && mkdir -p /data && chown -R 10001:10001 /data /opt/helpdesk
COPY --chown=10001:10001 app/ ./app/
COPY --chown=10001:10001 wsgi.py ./
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=2)" || exit 1
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "1", "--threads", "4", "--access-logfile", "-", "wsgi:app"]
