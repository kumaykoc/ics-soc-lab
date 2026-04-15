#!/usr/bin/env python3
from __future__ import annotations

import glob
import json
import os
import re
import ipaddress
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from collections import deque, defaultdict

# --- 1️⃣ Konfigürasyon & Yardımcılar ---
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
INCIDENT_GLOB_ALL = "/soc/incidents/*/*.json"
DEFAULT_OUT_PATH = "/soc/campaigns/campaigns.json"
ATTR_WINDOW_SECONDS = 180  # 3 Dakikalık korelasyon penceresi

ICS_NET_TYPES = {
    "ics_port_activity",
    "ics_modbus_write",
    "ics_illegal_write",
    "ics_write_flood",
}

ICS_IMPACT_TYPES = {
    "ics_safety_trip",
    "ics_illegal_write",
    "ics_write_flood",
}

def is_ipv4(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except Exception:
        return False

# --- 2️⃣ Event Modeli & Sınıflandırıcı ---
@dataclass
class Event:
    ts: datetime
    src_ip: str
    etype: str
    severity: int
    meta: Dict[str, Any] = None

    def copy(self, **changes):
        return replace(self, **changes)

def classify_incident(inc: dict) -> str:
    iid = (inc.get("incident_id") or "").lower()
    alert = inc.get("alert") or {}
    sig = (alert.get("signature") or alert.get("msg") or "").lower()
    proto = (inc.get("protocol") or "").lower()
    dest = inc.get("destination") or {}
    dport = dest.get("port") if isinstance(dest, dict) else None

    if "sshfail" in iid or "failed password" in sig or "ssh brute" in sig:
        return "ssh_bruteforce"
    if "ics attack" in sig and "modbus" in sig and "write" in sig:
        return "ics_modbus_write"
    if "ics lab traffic detected" in sig or dport == 5020 or proto == "modbus":
        return "ics_port_activity"
    if any(x in iid for x in ["ics_safety_trip", "safety_trip"]):
        return "ics_safety_trip"
    return "other"

# --- 3️⃣ Attribution (Atıf) Motoru ---
def pick_suspect_ip(recent_net_events: deque[Event]) -> Optional[str]:
    """Window içindeki en aktif saldırgan IP'yi seçer."""
    counts = defaultdict(int)
    for e in recent_net_events:
        if not is_ipv4(e.src_ip): continue
        if e.etype in ICS_NET_TYPES:
            counts[e.src_ip] += 1
    if not counts: return None
    return max(counts.items(), key=lambda x: x[1])[0]

def attribute_plc_impacts(events: List[Event]) -> List[Event]:
    """PLC_INTERNAL olaylarını şüpheli IP'lere bağlar."""
    recent = deque()
    out = []
    for e in events:
        cutoff = e.ts - timedelta(seconds=ATTR_WINDOW_SECONDS)
        while recent and recent[0].ts < cutoff:
            recent.popleft()

        if e.src_ip == "PLC_INTERNAL" and e.etype in ICS_IMPACT_TYPES:
            suspect = pick_suspect_ip(recent)
            if suspect:
                e2 = e.copy(
                    src_ip=suspect,
                    meta={
                        "attributed_from": "PLC_INTERNAL",
                        "attribution_window_s": ATTR_WINDOW_SECONDS
                    }
                )
                out.append(e2)
        recent.append(e)
    return out

# --- 4️⃣ Risk & Campaign Motoru ---
def compute_risk(type_counts: Dict[str, int]) -> Tuple[str, int, Dict[str, Any]]:
    base = 0
    if type_counts.get("ics_safety_trip", 0) > 0: base += 45
    if type_counts.get("ics_modbus_write", 0) > 0: base += 35
    
    score = (base + min(25, sum(type_counts.values()) * 2)) * 1.5
    mult = 2.5 if any(k.startswith("ics_") for k in type_counts.keys()) else 1.0
    final_score = int(round(min(100, score * mult)))

    risk = "LOW"
    if final_score >= 85: risk = "CRITICAL"
    elif final_score >= 60: risk = "HIGH"

    return risk, final_score, {"asset_multiplier": mult}

def build_campaigns(events: List[Event]) -> List[Dict[str, Any]]:
    # A) Attribution Uygula
    attributed = attribute_plc_impacts(events)
    if attributed:
        events = events + attributed
        events.sort(key=lambda e: e.ts)

    # B) Kampanyaları Kümele
    by_ip: Dict[str, List[Event]] = {}
    for e in events:
        if e.src_ip == "internal_telemetry": continue
        by_ip.setdefault(e.src_ip, []).append(e)

    campaigns = []
    win = timedelta(minutes=10)

    for ip, evs in by_ip.items():
        cluster: List[Event] = []
        def flush():
            if not cluster: return
            counts = defaultdict(int)
            for e in cluster: counts[e.etype] += 1
            risk, score, explain = compute_risk(counts)
            
            campaigns.append({
                "src_ip": ip,
                "risk": risk,
                "risk_score": score,
                "type_counts": dict(counts),
                "start": cluster[0].ts.isoformat(),
                "end": cluster[-1].ts.isoformat(),
                "is_attributed": any(e.meta and "attributed_from" in e.meta for e in cluster)
            })

        for e in evs:
            if cluster and (e.ts - cluster[-1].ts > win):
                flush(); cluster = []
            cluster.append(e)
        flush()
    return sorted(campaigns, key=lambda x: x["risk_score"], reverse=True)

# --- 5️⃣ Main ---
def main():
    raw_events = []
    for p in glob.glob(INCIDENT_GLOB_ALL):
        try:
            with open(p, "r") as f: data = json.load(f)
            src_raw = data.get("source", {})
            src_ip = src_raw.get("ip") if isinstance(src_raw, dict) else str(src_raw)
            
            etype = data.get("type") or classify_incident(data)
            
            if etype.startswith("ics_") and not is_ipv4(src_ip):
                src_ip = "PLC_INTERNAL"
            elif not is_ipv4(src_ip):
                src_ip = "internal_telemetry"

            raw_events.append(Event(
                ts=datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00").replace("+0300", "+03:00").replace("+0200", "+02:00")).replace(tzinfo=None),
                src_ip=src_ip, etype=etype, severity=3
            ))
        except: continue

    raw_events.sort(key=lambda x: x.ts)
    camps = build_campaigns(raw_events)
    
    with open(DEFAULT_OUT_PATH, "w") as f:
        json.dump({"generated_at": datetime.now(timezone.utc).isoformat(), "campaigns": camps}, f, indent=2)

if __name__ == "__main__":
    main()
