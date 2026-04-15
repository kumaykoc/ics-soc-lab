import os
import time
import subprocess

INCIDENT_DIR = "/soc/incidents"

def newest_mtime(path):
    newest = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                t = os.path.getmtime(os.path.join(root, f))
                newest = max(newest, t)
            except:
                pass
    return newest

def rebuild():
    subprocess.call(["/usr/bin/python3", "/home/kocak/ioc_builder.py"])
    subprocess.call(["/usr/bin/python3", "/home/kocak/ioc_builder_signal.py"])

def main():
    print("[*] IOC event watcher started")
    last = newest_mtime(INCIDENT_DIR)

    while True:
        time.sleep(2)
        cur = newest_mtime(INCIDENT_DIR)
        if cur > last:
            last = cur
            print("[!] Incident change detected → rebuilding feeds")
            rebuild()

if __name__ == "__main__":
    main()
