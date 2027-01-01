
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
    && rm -rf /var/lib/apt/lists/*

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
