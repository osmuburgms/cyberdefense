FROM python:3.14-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --requirement requirements.txt && \
    python -m pip check

COPY attempts.py backend_client.py blocklists.py engine.py dns_server.py sensor.py ./
RUN install -d -o 10001 -g 10001 /var/lib/cyberdefense-lists
USER 10001:10001

# El motor, el DNS y el sensor renuevan este archivo en cada ciclo completado.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, sys, time; sys.exit(time.time() - os.path.getmtime('/tmp/cyberdefense-firewall-ready') > 45)"]

CMD ["python", "engine.py"]
