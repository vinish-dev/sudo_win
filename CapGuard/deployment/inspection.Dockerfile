FROM python:3.13-slim
WORKDIR /opt/capguard
COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir .
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["python", "-I", "-B", "-m", "capguard.remote.worker"]
