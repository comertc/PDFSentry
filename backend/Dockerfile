FROM python:3.14-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install --no-install-recommends -y qpdf \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 pdfsentry \
    && useradd --uid 10001 --gid pdfsentry --no-create-home --shell /usr/sbin/nologin pdfsentry

WORKDIR /app
COPY pyproject.toml alembic.ini ./
COPY app ./app
COPY migrations ./migrations
COPY scripts ./scripts
RUN pip install .
RUN mkdir -p /data/quarantine /data/analysis /data/released \
    && chown -R pdfsentry:pdfsentry /data

USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
