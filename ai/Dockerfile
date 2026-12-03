FROM python:3.14-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IPS_DEPLOYMENT=container

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
    && python -m pip check

COPY scripts/realtime_detector.py scripts/
COPY models/lightgbm_ram_optimizado.txt models/label_encoder_ram_optimizado.pkl models/

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
    CMD test -f /tmp/cyberdefense-detector-ready

CMD ["python", "scripts/realtime_detector.py"]
