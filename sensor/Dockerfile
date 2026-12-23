FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.txt \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/moneypot
COPY forwarder.py .
USER 10001:10001
ENTRYPOINT ["python", "-I", "-B", "-u", "/app/forwarder.py"]
