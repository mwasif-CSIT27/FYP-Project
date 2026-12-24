FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 postgresql-client \
    && rm -rf /var/lib/apt/lists/*

COPY nidps_pipeline/requirements.txt /app/nidps_pipeline/requirements.txt
RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir -r /app/nidps_pipeline/requirements.txt

COPY . /app

RUN groupadd --system app \
    && useradd --system --gid app --home-dir /app app \
    && mkdir -p /app/nidps_pipeline/data /app/nidps_pipeline/reports/figures /app/nidps_pipeline/suricata/logs \
    && chown -R app:app /app/nidps_pipeline/data /app/nidps_pipeline/reports /app/nidps_pipeline/suricata/logs

USER app

ENV MPLCONFIGDIR=/tmp/matplotlib

EXPOSE 8000

CMD ["python", "start_system/app.py", "--no-suricata", "--host", "0.0.0.0", "--port", "8000", "--backend", "redis"]
