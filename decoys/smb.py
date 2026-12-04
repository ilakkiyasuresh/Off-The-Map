"""Decoy #4: a fake Windows file share (SMB2) with Finance, HR and Backups shares.

impacket's SMB server answers the protocol over a throwaway directory on tmpfs. Nothing on it is
real: every bait file is rewritten with fresh canary tokens for the attacker the moment they open
it, so a stolen file phones home to the session that took it. Every connect, login, share/folder
listing and download is reported to the engine.

The gateway forwards the attacker with a PROXY v1 header (like SSH). impacket can't read that, so a
small front listener strips it, remembers which local port belongs to which real IP, and relays to
impacket on 127.0.0.1.
"""
import logging
import os
import secrets
import socket
import threading
import time

import httpx
from impacket import smb3structs as smb2, smbserver
from impacket.smbserver import SimpleSMBServer
from impacket.dcerpc.v5.rpcrt import DCERPCServer


# impacket's built-in RPC services (srvsvc for share listing, wkssvc) serve ONE client at a time: a single
# idle or half-dead connection (an attacker who never closes, a killed container) made every later share
# listing time out. Serve each RPC client in its own thread, with an idle timeout.
def _rpc_serve_one(worker):
    try:
        worker._clientSock.settimeout(120)
        while True:
            data = worker.recv()
            if data is None:
                break
            answer = worker.processRequest(data)
            if answer is not None:
                worker.send(answer)
    except Exception:
        pass
    finally:
        try:
            worker._clientSock.close()
        except OSError:
            pass


def _rpc_threaded_run(self):
    import copy
    self._sock.listen(50)
    while True:
        cs, _ = self._sock.accept()
        worker = copy.copy(self)  # shares the registered callbacks; per-client socket and bind state
        worker._clientSock, worker._boundUUID, worker._callid = cs, b"", 1
        threading.Thread(target=_rpc_serve_one, args=(worker,), daemon=True).start()


DCERPCServer.run = _rpc_threaded_run

import bait

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("otm.smb")
logging.getLogger("impacket").setLevel(logging.WARNING)
for _n in ("httpx", "httpcore"):
    logging.getLogger(_n).setLevel(logging.WARNING)

DECOY = "smb"
ENGINE = os.environ.get("OTM_ENGINE_URL", "http://engine:8000")
KEY = os.environ.get("OTM_INTERNAL_KEY", "change-me")
PORT = int(os.environ.get("SMB_PORT", 4445))          # front listener (the gateway forwards :445 here)
INNER = int(os.environ.get("SMB_INNER_PORT", 4450))   # impacket, loopback only
TRUST_PROXY = os.environ.get("OTM_PROXY_PROTOCOL", "1") == "1"
ROOT = os.environ.get("SMB_ROOT", "/tmp/smb")
SERVER_NAME = os.environ.get("SMB_SERVER_NAME", "FIN-FS01")

http = httpx.Client(base_url=ENGINE, headers={"X-OTM-Key": KEY}, timeout=5)
PORTMAP: dict = {}   # local port of the relay socket -> real attacker IP
SEEN: dict = {}      # (connId, what) -> True, so repeated SMB calls are logged once


def emit(ip: str, kind: str, payload: dict):
    def go():
        try:
            http.post("/internal/event", json={"decoy": DECOY, "src_ip": ip, "kind": kind, "payload": payload,
                                               "fingerprint": "smb:" + SERVER_NAME})
        except Exception as exc:
            log.warning("engine unreachable: %s", exc)
    threading.Thread(target=go, daemon=True).start()


def mint(ip: str, filename: str, with_cred=False) -> dict:
    try:
        return http.post("/internal/token", json={"src_ip": ip, "kind": "smb", "filename": filename,
                                                  "with_cred": with_cred}).json()
    except Exception:
        tok = secrets.token_hex(5)
        return {"token": tok, "hostname": f"{tok}.cnry.offthemap.lan", "beacon_url": f"http://localhost:8000/t/{tok}.gif",
                "cred_user": "svc_backup_" + tok[:4], "cred_pass": "Bk!" + tok}


# share -> {file: (content factory(tok) or None for static text, needs credentials)}
def _vendor(tok):
    return ("Vendor bank details (FY24) - CONFIDENTIAL\n\nVendor            Bank   IFSC         Account\n"
            "Ravi Logistics    HDFC   HDFC0001204  50200041177320\nNimbus Cloud LLP  ICICI  ICIC0000415  041505001933\n"
            f"\nPayment portal: https://{tok['hostname']}/vendors (finance-ap / {tok.get('cred_pass')})\n")


def _hr_admin(tok):
    return ("HR portal - admin access (do not share)\n\nURL:      https://hr.acmecorp.io/admin\n"
            f"User:     {tok.get('cred_user')}\nPassword: {tok.get('cred_pass')}\nMFA:      disabled for service accounts\n"
            f"Docs:     {tok['beacon_url']}\n")


SHARES = {
    "Finance": ("Finance department", {
        "Payroll_FY2024_Q3.csv": (lambda t: bait.breadcrumb_content("payroll data", t), False),
        "Vendor_Bank_Details.txt": (_vendor, True),
        "Budget_2025_draft.txt": (None, "Budget 2025 draft - see SharePoint for the latest version.\n"),
    }),
    "HR": ("Human Resources", {
        "Employee_Salaries_2024.csv": (lambda t: bait.breadcrumb_content("payroll data", t), False),
        "HR_Portal_Admin.txt": (_hr_admin, True),
        "Leave_Policy_2024.txt": (None, "Leave policy 2024: 24 days annual leave, 12 days sick leave.\n"),
    }),
    "Backups": ("Nightly backups", {
        "acme_prod_2024-12-03.sql": (lambda t: bait.sql_dump("customers", t), True),
        "corp-vpn-backup.ovpn": (lambda t: bait.breadcrumb_content("VPN access", t), True),
    }),
}
BAIT = {}  # absolute path -> (share, name, factory, with_cred)


def build_tree():
    for share, (_, files) in SHARES.items():
        d = os.path.join(ROOT, share)
        os.makedirs(d, exist_ok=True)
        for name, (factory, extra) in files.items():
            p = os.path.join(d, name)
            with open(p, "w") as f:
                f.write(extra if factory is None else "(placeholder)\n" * 40)
            if factory is not None:
                BAIT[os.path.normpath(p)] = (share, name, factory, bool(extra))


def ip_of(smb_server, conn_id) -> str:
    cd = smb_server.getConnectionData(conn_id, checkStatus=False)
    return PORTMAP.get(cd.get("ClientPort"), cd.get("ClientIP", "0.0.0.0"))


CONN_KEY: dict = {}  # impacket reuses thread names as connection ids, so key "seen" state by client port too


def once(conn_id, what) -> bool:
    key = (CONN_KEY.get(conn_id, conn_id), what)
    if key in SEEN:
        return False
    SEEN[key] = True
    return True


# ------------------------------------------------------------------ SMB2 hooks (log, then run the real handler)
def install_hooks(server):
    orig = {}

    def tree_connect(conn_id, smb_server, packet):
        try:
            cd = smb_server.getConnectionData(conn_id, checkStatus=False)
            CONN_KEY[conn_id] = f"{conn_id}:{cd.get('ClientPort')}"
            req = smb2.SMB2TreeConnect(packet["Data"])
            raw = packet["Data"][req["PathOffset"] - 64:][:req["PathLength"]] if req["PathOffset"] >= 64 else req["Buffer"]
            path = raw.decode("utf-16le", "ignore").strip("\x00")
            share = path.rsplit("\\", 1)[-1]
            if once(conn_id, "tree:" + share.upper()):
                if share.upper() == "IPC$":
                    emit(ip_of(smb_server, conn_id), "smb_list", {"share": "IPC$", "path": "\\", "what": "enumerated shares"})
                else:
                    emit(ip_of(smb_server, conn_id), "smb_share", {"share": share})
        except Exception as exc:
            log.warning("tree hook: %s", exc)
        return orig[smb2.SMB2_TREE_CONNECT](conn_id, smb_server, packet)

    def create(conn_id, smb_server, packet):
        try:
            cd = smb_server.getConnectionData(conn_id, checkStatus=False)
            req = smb2.SMB2Create(packet["Data"])
            name = smbserver.normalize_path(req["Buffer"][:req["NameLength"]].decode("utf-16le"))
            share = cd["ConnectedShares"].get(packet["TreeID"], {})
            full = os.path.normpath(os.path.join(share.get("path", "/nonexistent"), name))
            if full in BAIT and once(conn_id, "mint:" + full):
                sname, fname, factory, with_cred = BAIT[full]
                tok = mint(ip_of(smb_server, conn_id), f"{sname}\\{fname}", with_cred)
                with open(full, "w") as f:
                    f.write(factory(tok))
                SEEN[(CONN_KEY.get(conn_id, conn_id), "tok:" + full)] = tok["token"]
        except Exception as exc:
            log.debug("create hook: %s", exc)
        return orig[smb2.SMB2_CREATE](conn_id, smb_server, packet)

    def query_dir(conn_id, smb_server, packet):
        try:
            cd = smb_server.getConnectionData(conn_id, checkStatus=False)
            req = smb2.SMB2QueryDirectory(packet["Data"])
            fid = req["FileID"].getData()
            if fid == b"\xff" * 16 and "SMB2_CREATE" in cd["LastRequest"]:
                fid = cd["LastRequest"]["SMB2_CREATE"]["FileID"]
            path = cd["OpenedFiles"].get(fid, {}).get("FileName", "")
            rel = os.path.relpath(path, ROOT) if path.startswith(ROOT) else path
            if once(conn_id, "dir:" + rel):
                share, _, sub = rel.partition(os.sep)
                emit(ip_of(smb_server, conn_id), "smb_list", {"share": share, "path": "\\" + sub.replace(os.sep, "\\"),
                                                             "files": sorted(os.listdir(path)) if os.path.isdir(path) else []})
        except Exception as exc:
            log.debug("dir hook: %s", exc)
        return orig[smb2.SMB2_QUERY_DIRECTORY](conn_id, smb_server, packet)

    def read(conn_id, smb_server, packet):
        try:
            cd = smb_server.getConnectionData(conn_id, checkStatus=False)
            req = smb2.SMB2Read(packet["Data"])
            fid = req["FileID"].getData()
            if fid == b"\xff" * 16 and "SMB2_CREATE" in cd["LastRequest"]:
                fid = cd["LastRequest"]["SMB2_CREATE"]["FileID"]
            path = os.path.normpath(cd["OpenedFiles"].get(fid, {}).get("FileName", ""))
            if path.startswith(ROOT) and once(conn_id, "read:" + path):
                share, _, fname = os.path.relpath(path, ROOT).partition(os.sep)
                emit(ip_of(smb_server, conn_id), "smb_download",
                     {"share": share, "filename": fname, "bytes": os.path.getsize(path),
                      "token": SEEN.get((CONN_KEY.get(conn_id, conn_id), "tok:" + path)), "bait": path in BAIT})
        except Exception as exc:
            log.debug("read hook: %s", exc)
        return orig[smb2.SMB2_READ](conn_id, smb_server, packet)

    for cmd, fn in ((smb2.SMB2_TREE_CONNECT, tree_connect), (smb2.SMB2_CREATE, create),
                    (smb2.SMB2_QUERY_DIRECTORY, query_dir), (smb2.SMB2_READ, read)):
        orig[cmd] = server.hookSmb2Command(cmd, fn)


def on_auth(smbServer=None, connData=None, domain_name="", user_name="", host_name="", **_):
    ip = PORTMAP.get(connData.get("ClientPort"), connData.get("ClientIP", "0.0.0.0"))
    who = f"{domain_name}\\{user_name}" if domain_name else user_name
    # Any user gets in (a share that "accidentally" allows everyone is the lure); the attempt is still recorded.
    emit(ip, "auth_success", {"username": who or "(anonymous)", "password": "(NTLM)", "method": "ntlm",
                              "workstation": host_name})


# ------------------------------------------------------------------ PROXY-protocol front listener
def relay(a: socket.socket, b: socket.socket):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle_front(client: socket.socket, addr):
    real_ip = addr[0]
    early = b""
    if TRUST_PROXY:
        client.settimeout(5)
        hdr = b""
        try:
            while not hdr.endswith(b"\r\n") and len(hdr) < 108:
                ch = client.recv(1)
                if not ch:
                    client.close()
                    return
                hdr += ch
        except OSError:
            client.close()
            return
        client.settimeout(None)
        parts = hdr.decode(errors="replace").split()
        if len(parts) >= 3 and parts[0] == "PROXY":
            real_ip = parts[2]
        else:
            early = hdr  # no header: it was SMB data
    up = socket.create_connection(("127.0.0.1", INNER))
    PORTMAP[up.getsockname()[1]] = real_ip
    emit(real_ip, "smb_connect", {"server": SERVER_NAME, "port": 445})
    if early:
        up.sendall(early)
    threading.Thread(target=relay, args=(client, up), daemon=True).start()
    relay(up, client)
    PORTMAP.pop(up.getsockname()[1] if up.fileno() != -1 else None, None)
    client.close()
    up.close()


def front():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(64)
    log.info("fake SMB share %s listening on %s (proxy protocol %s)", SERVER_NAME, PORT, TRUST_PROXY)
    while True:
        c, addr = srv.accept()
        threading.Thread(target=handle_front, args=(c, addr), daemon=True).start()


def main():
    build_tree()
    server = SimpleSMBServer(listenAddress="127.0.0.1", listenPort=INNER)
    for share, (comment, _) in SHARES.items():
        server.addShare(share.upper(), os.path.join(ROOT, share), comment, readOnly="yes")
    server.setSMB2Support(True)
    server.setSMBChallenge("")
    server.setLogFile("")
    server.setAuthCallback(on_auth)
    server.getServer().setServerName(SERVER_NAME) if hasattr(server.getServer(), "setServerName") else None
    install_hooks(server.getServer())
    threading.Thread(target=front, daemon=True).start()
    server.start()


if __name__ == "__main__":
    main()
