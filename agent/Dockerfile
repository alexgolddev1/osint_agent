FROM mcr.microsoft.com/playwright/python:v1.49.0-noble
WORKDIR /app
RUN pip install --no-cache-dir playwright==1.49.0
COPY common ./common
COPY tools ./tools
COPY agent ./agent
COPY tests ./tests
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "agent/agent.py"]
