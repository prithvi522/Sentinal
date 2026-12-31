FROM node:24-alpine AS frontend-build
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    XDG_CONFIG_HOME=/tmp/sentinelai-config \
    DATA_DIRECTORY=/app/data \
    REPORT_DIRECTORY=/app/data/generated_reports \
    WEB_DIST_DIR=/app/static
WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --system --gid 10001 sentinel \
    && useradd --system --uid 10001 --gid sentinel --home-dir /app --no-create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/data /app/static /var/data /var/data/generated_reports /tmp/sentinelai-pcap-uploads /tmp/sentinelai-config \
    && chown -R 10001:10001 /app/data /app/static /var/data /tmp/sentinelai-pcap-uploads /tmp/sentinelai-config
COPY --chown=0:0 backend/app ./app
COPY --from=frontend-build --chown=0:0 /frontend/dist ./static
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=20s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python", "-c", "import os, urllib.request; host=(os.environ.get('TRUSTED_HOSTS') or '127.0.0.1').split(',')[0].strip() or '127.0.0.1'; request=urllib.request.Request('http://127.0.0.1:8000/readyz', headers={'Host': host}); urllib.request.urlopen(request, timeout=3).read()"]
ENTRYPOINT ["python", "-m", "app.container_start"]
CMD ["api"]
