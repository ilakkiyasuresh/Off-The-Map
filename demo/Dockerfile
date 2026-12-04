FROM python:3.12-slim
RUN pip install --no-cache-dir requests==2.32.3 paramiko dnslib==0.9.26
WORKDIR /demo
COPY attack.py open_bait.py ./
ENTRYPOINT ["python", "-u", "attack.py"]
