import json
from datetime import datetime

IN_PATH = "/soc/ioc_feed.json"
OUT_PATH = "/soc/ioc_feed_signal.json"

KEEP_TYPES = {"ssh_bruteforce", "ics_modbus_write"}

def main():
    d = json.load(open(IN_PATH))
    out_items = []
    for item in d.get("items", []):
        types = item.get("top_types", [])
        kept = [t for t in types if t.get("type") in KEEP_TYPES]
        if not kept:
            continue
        # copy but keep only relevant types for dashboard
        new = dict(item)
        new["top_types"] = kept
        out_items.append(new)

    out = {
        "feed_name": "ICS-LAB-IOC-FEED-SIGNAL",
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "items": out_items,
    }
    json.dump(out, open(OUT_PATH, "w"), indent=2, ensure_ascii=False)
    print(f"[+] wrote {OUT_PATH} with {len(out_items)} IP(s)")

if __name__ == "__main__":
    main()
