import json
import os
import time
import subprocess
from datetime import datetime, timedelta
from typing import Dict

EVE_PATH = "/soc/suricata/eve.json"

TRIGGER_SIGNATURE = "ICS ATTACK - MODBUS WRITE"

PROTECTED_PORT = 5020

BLOCK_SECONDS = 60      # demo-friendly
BLOCK_AFTER = 2        # block on 2nd write attempt

blocks: Dict[str, datetime] = {}
write_counts: Dict[str, int] = {}

def run(cmd):
    subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def iptables_insert(ip):
    cmd = ["sudo", "iptables", "-I", "INPUT", "1", "-p", "tcp", "-s", ip, "--dport", str(PROTECTED_PORT), "-j", "DROP"]
    run(cmd)

def iptables_delete(ip):
    cmd = ["sudo", "iptables", "-D", "INPUT", "-p", "tcp", "-s", ip, "--dport", str(PROTECTED_PORT), "-j", "DROP"]
    run(cmd)

def follow(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            yield line

def unblock_due():
    now = datetime.utcnow()
    for ip, until in list(blocks.items()):
        if now >= until:
            print(f"[RESPONSE] Unblocking {ip}")
            for _ in range(3):
                iptables_delete(ip)
            del blocks[ip]
            write_counts.pop(ip, None)

def main():
    print("[RESPONSE] ICS auto-response started")

    for line in follow(EVE_PATH):
        unblock_due()

        try:
            ev = json.loads(line.strip())
        except Exception:
            continue

        if ev.get("event_type") != "alert":
            continue

        if ev.get("dest_port") != PROTECTED_PORT:
            continue

        sig = (ev.get("alert") or {}).get("signature", "")
        if sig != TRIGGER_SIGNATURE:
            continue

        src_ip = ev.get("src_ip")
        if not src_ip:
            continue

        write_counts[src_ip] = write_counts.get(src_ip, 0) + 1
        count = write_counts[src_ip]

        print(f"[RESPONSE] WRITE from {src_ip} (count={count})")

        if count < BLOCK_AFTER:
            continue

        if src_ip in blocks:
            continue

        until = datetime.utcnow() + timedelta(seconds=BLOCK_SECONDS)

        print(f"[RESPONSE] BLOCKING {src_ip} on port {PROTECTED_PORT} for {BLOCK_SECONDS}s")
        iptables_insert(src_ip)
        blocks[src_ip] = until

if __name__ == "__main__":
    if not os.path.exists(EVE_PATH):
        raise SystemExit("eve.json not found")
    main()

