FROM python:3.12-slim
RUN pip install --no-cache-dir requests==2.34.2 paramiko==5.1.0 dnslib==0.9.26 impacket==0.13.1
WORKDIR /demo
COPY attack.py open_bait.py selftest.py ./
ENTRYPOINT ["python", "-u", "attack.py"]
