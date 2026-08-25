FROM python:3.12-slim

# iproute2   -> ip link / ip xfrm state, for tunnel + IPsec introspection
# iputils    -> fallback ping, useful for debugging inside the container
# iperf3     -> optional throughput testing against Server B
RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 \
        iputils-ping \
        iperf3 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/tunnelmon

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY static ./static

ENV PYTHONUNBUFFERED=1 \
    CONFIG_PATH=/config/config.yml \
    DB_PATH=/data/tunnel.db

VOLUME ["/data"]

# Port comes from config; compose uses host networking so this is documentation.
EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request,os,sys; \
        p=os.environ.get('PANEL_PORT','8088'); \
        sys.exit(0 if urllib.request.urlopen(f'http://127.0.0.1:{p}/api/health',timeout=4).status==200 else 1)"

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PANEL_PORT:-8088} --no-access-log"]
