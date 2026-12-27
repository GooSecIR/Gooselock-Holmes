FROM python:3.12-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/vol-cache

RUN pip install --no-cache-dir "volatility3>=2.26,<3" "capstone>=5,<6"

COPY --chmod=755 vol_wrap.py /tool/vol_wrap.py
WORKDIR /output
ENTRYPOINT ["python3", "/tool/vol_wrap.py"]
