FROM python:3.12-slim
WORKDIR /app
COPY common ./common
COPY tools/icp_bugscaner/tool.py .
ENV PYTHONPATH=/app
ENTRYPOINT ["python", "tool.py"]
