FROM python:3.10.22-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IPS_DEPLOYMENT=container

WORKDIR /app

COPY requirements.txt ./
# Ryu 4.34 needs the setuptools version used by the native installer.
RUN python -m pip install --no-cache-dir pip==24.0 setuptools==65.5.0 wheel==0.41.2 \
    && python -m pip install --no-cache-dir --no-build-isolation -r requirements.txt \
    && python -m pip check

COPY patch/wsgi.py /tmp/ryu-wsgi.py
RUN python -c "import shutil, sysconfig; from pathlib import Path; shutil.move('/tmp/ryu-wsgi.py', Path(sysconfig.get_path('purelib')) / 'ryu/app/wsgi.py')" \
    && python -c "from ryu.app.wsgi import WSGIApplication" \
    && groupadd --gid 10001 ryu \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent ryu

COPY ryu_ips_controller.py firewall_rules.py ./

USER 10001:10001

EXPOSE 6653 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8080/health', timeout=2).close()"]

CMD ["python", "-m", "ryu.cmd.manager", "--ofp-listen-host", "0.0.0.0", "--ofp-tcp-listen-port", "6653", "--wsapi-host", "0.0.0.0", "--wsapi-port", "8080", "/app/ryu_ips_controller.py", "/app/firewall_rules.py"]
