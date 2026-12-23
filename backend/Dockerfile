FROM python:3.14-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IPS_DEPLOYMENT=container

WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --requirement requirements.txt && \
    python -m pip check

COPY main.py notifications.py settings.py host_config.py firewall_api.py firewall_history.py firewall_policy.py firewall_catalog.json crear_usuarios_iniciales.py ./
USER 10001:10001
EXPOSE 8001
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001", "--ws", "none", "--no-access-log"]
