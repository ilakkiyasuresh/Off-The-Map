FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir aiohttp==3.14.5
WORKDIR /app
COPY gateway.py .
CMD ["python", "-u", "gateway.py"]
