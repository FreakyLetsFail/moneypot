FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
# Minimal, explicitly locked dependency closure for HTTP, MySQL and Redis only.
COPY open-runtime/requirements.txt /opt/requirements.txt
RUN install -d -m 0755 /etc/opencanaryd && pip install --only-binary=:all: --no-deps --require-hashes --no-cache-dir -r /opt/requirements.txt
COPY --chmod=0644 open-runtime/start.py check_listener.py /opt/
COPY --chmod=0644 canary_output.py /usr/local/lib/python3.13/site-packages/
COPY --chmod=0644 opencanary.conf /etc/opencanaryd/opencanary.conf
USER 10002:10002
ENTRYPOINT ["python", "-I", "-B", "/opt/start.py"]
