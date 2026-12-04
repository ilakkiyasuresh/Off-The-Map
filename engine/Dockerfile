# ---- build the dashboard ----
FROM node:22-alpine AS ui
WORKDIR /ui
COPY dashboard/package.json dashboard/package-lock.json* ./
RUN npm ci || npm install
COPY dashboard/ ./
RUN npm run build

# ---- engine ----
FROM python:3.12-slim
WORKDIR /app
COPY engine/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY engine/ .
COPY --from=ui /ui/dist ./static
ENV OTM_STATIC=/app/static PYTHONDONTWRITEBYTECODE=1
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header"]
