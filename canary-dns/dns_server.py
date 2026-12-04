"""Canary DNS server (ported from the DNS-filter project's dnslib server).

Every bait file carries a unique hostname <token>.<canary domain>. When the stolen file is opened or
imported anywhere, a resolver looks that name up and the query lands here: we report the token and
the resolver's IP to the engine, which links it back to the session that stole the file.
It also answers lure names (db-backup.corp.lan ...) with the decoy's address.
"""
import json
import logging
import os
import socketserver
import threading
import urllib.request

from dnslib import QTYPE, RCODE, RR, A, DNSRecord

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("otm.dns")

DOMAIN = os.environ.get("OTM_CANARY_DOMAIN", "cnry.offthemap.lan").strip(".").lower()
ENGINE = os.environ.get("OTM_ENGINE_URL", "http://engine:8000")
KEY = os.environ.get("OTM_INTERNAL_KEY", "change-me")
ANSWER_IP = os.environ.get("OTM_CANARY_ANSWER_IP", "127.0.0.1")
LURE_IP = os.environ.get("OTM_LURE_IP", "127.0.0.1")
DEFAULT_LURES = "db-backup.corp.lan,ops-console.corp.lan,ops-db-01.corp.lan"
LURES = {n.strip().lower() for n in os.environ.get("OTM_LURE_NAMES", DEFAULT_LURES).split(",") if n.strip()}
PORT = int(os.environ.get("DNS_PORT", 53))


def report(token: str, client_ip: str, qname: str, qtype: str):
    body = json.dumps({"decoy": "canary", "src_ip": client_ip, "kind": "canary_dns",
                       "payload": {"token": token, "qname": qname, "qtype": qtype, "opener_ip": client_ip}}).encode()
    req = urllib.request.Request(f"{ENGINE}/internal/event", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-OTM-Key": KEY})
    try:
        urllib.request.urlopen(req, timeout=3).read()
    except Exception as exc:
        log.warning("engine unreachable: %s", exc)


def answer(data: bytes, client_ip: str) -> bytes:
    req = DNSRecord.parse(data)
    reply = req.reply()
    qname = str(req.q.qname).rstrip(".").lower()
    qtype = QTYPE[req.q.qtype]
    if qname.endswith("." + DOMAIN):
        labels = qname[: -len(DOMAIN) - 1].split(".")
        token = labels[-1]
        log.info("CANARY token=%s from %s (%s %s)", token, client_ip, qtype, qname)
        threading.Thread(target=report, args=(token, client_ip, qname, qtype), daemon=True).start()
        if req.q.qtype == QTYPE.A:
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A(ANSWER_IP), ttl=0))
    elif qname in LURES:
        if req.q.qtype == QTYPE.A:
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A(LURE_IP), ttl=60))
    elif qname == DOMAIN:
        pass
    else:
        reply.header.rcode = RCODE.NXDOMAIN
    return reply.pack()


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            sock.sendto(answer(data, self.client_address[0]), self.client_address)
        except Exception as exc:
            log.warning("bad query from %s: %s", self.client_address[0], exc)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            ln = int.from_bytes(self.request.recv(2), "big")
            resp = answer(self.request.recv(ln), self.client_address[0])
            self.request.sendall(len(resp).to_bytes(2, "big") + resp)
        except Exception as exc:
            log.warning("bad tcp query: %s", exc)


if __name__ == "__main__":
    udp = socketserver.ThreadingUDPServer(("0.0.0.0", PORT), UDPHandler)
    tcp = socketserver.ThreadingTCPServer(("0.0.0.0", PORT), TCPHandler)
    threading.Thread(target=tcp.serve_forever, daemon=True).start()
    log.info("canary DNS on :%s for *.%s", PORT, DOMAIN)
    udp.serve_forever()
