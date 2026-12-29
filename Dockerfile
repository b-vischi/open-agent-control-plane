FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY examples/ ./examples/
COPY ui/ ./ui/

RUN pip install --no-cache-dir .

EXPOSE 8080 8081

CMD ["oacp-proxy"]