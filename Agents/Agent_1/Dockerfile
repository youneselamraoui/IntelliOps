FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY Agent_1/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY Agent_1/ ./Agent_1/
COPY shared/ ./shared/

# Les imports d'Agent_1 sont relatifs à son dossier (from models.event import Event...)
WORKDIR /app/Agent_1

RUN useradd --create-home --uid 10001 agent \
    && mkdir -p /app/Agent_1/data \
    && chown -R agent:agent /app/Agent_1/data
USER agent

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"

# Mode push : récepteur de webhooks GitLab toujours en écoute.
# L'ancien mode (SonarQube / Trivy en pull) reste lançable avec : python agent1.py
CMD ["uvicorn", "webhook_server:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
