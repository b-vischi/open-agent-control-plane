FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10001 oacp \
    && useradd --uid 10001 --gid oacp --shell /usr/sbin/nologin --create-home oacp

WORKDIR /app
COPY schemas/ ./schemas/

COPY pyproject.toml README.md ./
COPY examples/ ./examples/
COPY ui/ ./ui/

RUN pip install --no-cache-dir . \
    && mkdir -p /data \
    && chown -R oacp:oacp /app /data

USER oacp

EXPOSE 8080 8081

CMD ["oacp-proxy"]