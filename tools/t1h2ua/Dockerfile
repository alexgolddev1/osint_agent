FROM python:3.12-slim
WORKDIR /app
COPY common ./common
COPY tools/t1h2ua/tool.py .
ENV PYTHONPATH=/app
ENTRYPOINT ["python", "tool.py"]
