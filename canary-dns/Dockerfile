FROM python:3.12-slim
RUN pip install --no-cache-dir dnslib==0.9.26
WORKDIR /app
COPY dns_server.py .
USER nobody
CMD ["python", "-u", "dns_server.py"]
