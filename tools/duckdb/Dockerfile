FROM python:3.12-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir duckdb pandas openpyxl pyarrow
COPY tool.py /tool.py
CMD ["python", "/tool.py"]
