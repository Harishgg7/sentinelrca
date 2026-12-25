# Stage 1: Build React Reviewer Dashboard
FROM node:22-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci || npm install
COPY frontend/ ./
RUN npm run build

# Stage 2: Python Backend + Built Static UI
FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir uv

COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY playbooks/ ./playbooks/
COPY synthetic_incidents/ ./synthetic_incidents/
COPY docs/ ./docs/
COPY sample_inputs/ ./sample_inputs/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN uv pip install --system --no-cache .
RUN python synthetic_incidents/generator.py && python synthetic_incidents/hard_generator.py && sentinelrca export-schemas && sentinelrca validate-playbooks

RUN useradd --create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/artifacts/runs /app/artifacts/decisions /app/artifacts/uploads \
    && chown -R sentinel:sentinel /app/artifacts

USER sentinel
EXPOSE 8000
CMD ["sentinelrca", "serve", "--host", "0.0.0.0", "--port", "8000"]
