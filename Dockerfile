FROM python:3.13-slim
WORKDIR /app
COPY runner.py security.py /app/
USER 65532:65532
ENTRYPOINT ["python", "-B", "/app/runner.py"]
