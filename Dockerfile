FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_DB=/data/workbench.sqlite3

COPY pyproject.toml README.md LICENSE ./
COPY aegis/ ./aegis/
COPY rules/ ./rules/
COPY sites/ ./sites/
COPY docs/ ./docs/
COPY examples/ ./examples/

RUN pip install --no-cache-dir -e . && mkdir -p /data /app/logs /app/reports

EXPOSE 5000

CMD ["python", "-m", "aegis.cli", "web", "--host", "0.0.0.0", "--port", "5000", "--no-browser"]
