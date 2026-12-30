FROM mcr.microsoft.com/playwright/python:v1.49.0-noble
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends nmap && rm -rf /var/lib/apt/lists/*
COPY agent/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common ./common
COPY tools ./tools
COPY agent ./agent
COPY tests ./tests
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1
CMD ["python", "-m", "agent.server"]
