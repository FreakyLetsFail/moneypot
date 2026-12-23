FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS ui
WORKDIR /ui
COPY web/package*.json ./
RUN npm ci --ignore-scripts --no-fund --no-audit
COPY web/ ./
RUN npm run build

FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MP_DB=/data/hive.sqlite
COPY hive/requirements.txt ./
RUN pip install --require-hashes --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY hive/ ./hive/
COPY --from=ui /ui/dist ./web/dist
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn","hive.app:create_app","--factory","--host","0.0.0.0","--port","8000","--no-proxy-headers","--no-access-log"]
