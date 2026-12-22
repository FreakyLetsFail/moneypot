FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS ui
WORKDIR /ui
COPY web/package*.json ./
RUN npm ci --ignore-scripts --no-fund --no-audit
COPY web/ ./
RUN npm run build

FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MP_DB=/data/hive.sqlite
COPY hive/requirements.txt ./
RUN pip install --require-hashes --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY hive/ ./hive/
COPY --from=ui /ui/dist ./web/dist
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn","hive.app:create_app","--factory","--host","0.0.0.0","--port","8000","--no-proxy-headers","--no-access-log"]
