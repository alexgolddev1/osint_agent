FROM python:3.12-slim
WORKDIR /app
COPY common ./common
COPY tools/shodan_internetdb/tool.py .
ENV PYTHONPATH=/app
ENTRYPOINT ["python", "tool.py"]
