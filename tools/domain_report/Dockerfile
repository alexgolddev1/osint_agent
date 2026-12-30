FROM python:3.12-slim
WORKDIR /app
COPY common ./common
COPY tools ./tools
ENV PYTHONPATH=/app
ENTRYPOINT ["python", "tools/domain_report/tool.py"]
