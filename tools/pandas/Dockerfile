FROM python:3.12-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir pandas numpy openpyxl
COPY tool.py /tool.py
CMD ["python", "/tool.py"]
