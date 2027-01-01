
FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

WORKDIR /app

# Nmap, testssl.sh и системные зависимости
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    nmap-common \
    ca-certificates \
    iputils-ping \
    dnsutils \
    traceroute \
    testssl.sh \
    openssl \
    bsdmainutils \
    whatweb \
    curl \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# httpx (ProjectDiscovery) — скачивается при сборке, пин версии
RUN curl -sSL https://github.com/projectdiscovery/httpx/releases/download/v1.6.9/httpx_1.6.9_linux_amd64.zip -o /tmp/httpx.zip \
    && unzip -o /tmp/httpx.zip httpx -d /usr/local/bin \
    && chmod +x /usr/local/bin/httpx \
    && rm /tmp/httpx.zip \
    && httpx -version

# Python-зависимости
COPY agent/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Проект
COPY common ./common
COPY tools ./tools
COPY agent ./agent
COPY tests ./tests

# Python
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# Проверка Nmap и NSE
RUN nmap --version && \
    test -d /usr/share/nmap/scripts && \
    nmap --script-help ssl-cert >/dev/null

CMD ["python", "-m", "agent.server"]
