FROM python:3.12-slim

ARG XRAY_VERSION=v26.12.22
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /app/xray_bin \
    && curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip" -o /tmp/xray.zip \
    && unzip -o /tmp/xray.zip -d /app/xray_bin \
    && chmod +x /app/xray_bin/xray \
    && rm -f /tmp/xray.zip

COPY . /app

ENV PYTHONUNBUFFERED=1
ENV PYTHONIOENCODING=utf-8
EXPOSE 8080

CMD ["python3", "-m", "vpn_sub", "--repo-dir", "/app", "daemon"]
