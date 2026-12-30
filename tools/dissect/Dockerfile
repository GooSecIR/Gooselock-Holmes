FROM python:3.12-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir "dissect.target[full]" dissect.esedb
COPY --chmod=755 detect_target.sh /tool/detect_target.sh
COPY --chmod=755 run.sh /tool/run.sh
COPY --chmod=755 fs.sh /tool/fs.sh
COPY --chmod=755 tree.py /tool/tree.py
COPY --chmod=755 extract_all.py /tool/extract_all.py
COPY --chmod=755 bundle.sh /tool/bundle.sh
COPY --chmod=755 wrap.sh /tool/wrap.sh
