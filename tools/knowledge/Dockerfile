FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    KNOWLEDGE_DB=/knowledge/knowledge.db

WORKDIR /opt/knowledge
COPY tool.py /opt/knowledge/tool.py

CMD ["python3", "/opt/knowledge/tool.py"]
