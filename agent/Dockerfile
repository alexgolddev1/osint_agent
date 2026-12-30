FROM python:3.12-slim
WORKDIR /app
COPY common ./common
COPY tools ./tools
COPY agent ./agent
COPY tests ./tests
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "agent/agent.py"]
