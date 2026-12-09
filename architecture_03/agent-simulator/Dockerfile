# Build from repository root:
#   docker build -f architecture_03/agent-simulator/Dockerfile -t arch03-agent-simulator .
# Run inside arch03_isolated_net:
#   docker run --rm --network arch03_isolated_net \
#     -v "${PWD}/architecture_03/experiments/results:/results" \
#     arch03-agent-simulator python -m architecture_03.experiments.workloads.e2e_milestone5

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/architecture_03/agent-simulator \
    KEYCLOAK_TOKEN_URL=http://keycloak:8080/realms/arch03/protocol/openid-connect/token \
    GATEWAY_URL=http://mcp-gateway:8002 \
    BROKER_URL=http://revocation-broker:8001 \
    MOCK_RESOURCE_URL=http://mock-mcp-server:8003 \
    EXPERIMENT_RESULTS_DIR=/results \
    RANDOM_SEED=42

WORKDIR /app

COPY architecture_03/agent-simulator/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY architecture_03/shared /app/architecture_03/shared
COPY architecture_03/agent-simulator /app/architecture_03/agent-simulator
COPY architecture_03/experiments /app/architecture_03/experiments

CMD ["python", "-m", "app.cli", "smoke"]
