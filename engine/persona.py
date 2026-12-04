"""Rotating decoy identity. One persona is picked when the engine starts, so a restarted trap looks like a
different machine to anyone who scanned it before. Decoys fetch it from /internal/persona at startup.

Override the lists with comma-separated env vars: OTM_DECOY_HOSTNAMES, OTM_SSH_BANNERS, OTM_WEB_BANNERS.
Set OTM_PERSONA_ROTATE=0 to always use the first entry of each list (stable demos)."""
import os
import random

HOSTNAMES = ["ops-db-01", "prod-db-02", "fin-sql-01", "pay-db-03", "erp-db-01", "acme-mysql-02"]
SSH_BANNERS = ["OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
               "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"]
WEB_BANNERS = ["nginx/1.18.0 (Ubuntu)", "nginx/1.22.1", "nginx/1.24.0 (Ubuntu)", "nginx/1.18.0"]


def _list(env, default):
    v = [x.strip() for x in os.environ.get(env, "").split(",") if x.strip()]
    return v or default


def pick() -> dict:
    rotate = os.environ.get("OTM_PERSONA_ROTATE", "1") != "0"
    choose = random.choice if rotate else (lambda xs: xs[0])
    return {"hostname": choose(_list("OTM_DECOY_HOSTNAMES", HOSTNAMES)),
            "ssh_banner": choose(_list("OTM_SSH_BANNERS", SSH_BANNERS)),
            "web_banner": choose(_list("OTM_WEB_BANNERS", WEB_BANNERS)),
            "rotated": rotate}


PERSONA = pick()
