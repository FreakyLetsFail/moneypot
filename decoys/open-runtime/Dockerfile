FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
# Minimal, explicitly locked dependency closure for HTTP, MySQL and Redis only.
COPY open-runtime/requirements.txt /opt/requirements.txt
RUN install -d -m 0755 /etc/opencanaryd && pip install --only-binary=:all: --no-deps --require-hashes --no-cache-dir -r /opt/requirements.txt
COPY --chmod=0644 open-runtime/start.py check_listener.py /opt/
COPY --chmod=0644 canary_output.py /usr/local/lib/python3.13/site-packages/
COPY --chmod=0644 opencanary.conf /etc/opencanaryd/opencanary.conf
USER 10002:10002
ENTRYPOINT ["python", "-I", "-B", "/opt/start.py"]
