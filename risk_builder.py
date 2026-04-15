import json
from datetime import datetime

# MANUAL INPUT (from your scan results)
DISCOVERED_HOSTS = [
    {"ip": "192.168.63.31",  "note": "Unknown (Intel MAC vendor)"},
    {"ip": "192.168.63.48",  "note": "Unknown"},
    {"ip": "192.168.63.52",  "note": "Unknown"},
    {"ip": "192.168.63.131", "note": "Raspberry Pi (ICS PLC + SOC)"},
]

# Port scan for PLC host
PLC_PORTS = [
    {"port": 22,   "proto": "tcp", "service_guess": "ssh",         "state": "open"},
    {"port": 5020, "proto": "tcp", "service_guess": "unknown",     "state": "open", "meaning": "ICS Modbus-TCP (lab port)"},
]

OUT_JSON = "/soc/risk_report.json"
OUT_MD   = "/soc/risk_report.md"

def score_port(p: int) -> int:
    # simple, explainable scoring
    if p in (502, 5020, 20000):  # common ICS-ish demo ports
        return 50
    if p == 22:
        return 15
    return 5

def main():
    generated_at = datetime.utcnow().isoformat() + "Z"

    assets = []
    for h in DISCOVERED_HOSTS:
        assets.append({
            "ip": h["ip"],
            "note": h["note"],
            "risk": "unknown",
            "findings": [],
            "recommendations": [],
        })

    # mark PLC asset with details
    plc = next(a for a in assets if a["ip"] == "192.168.63.131")

    risk_points = 0
    findings = []

    for prt in PLC_PORTS:
        rp = score_port(prt["port"])
        risk_points += rp
        findings.append({
            "type": "open_port",
            "port": prt["port"],
            "proto": prt["proto"],
            "service_guess": prt.get("service_guess", ""),
            "meaning": prt.get("meaning", ""),
            "risk_points": rp,
        })

    # explainable risk decision
    if any(p["port"] in (502, 5020) for p in PLC_PORTS):
        findings.append({
            "type": "ics_exposure",
            "detail": "Modbus-like service reachable on network. Typically lacks auth/encryption; allows command/write abuse.",
            "risk_points": 40,
        })
        risk_points += 40

    # classify
    if risk_points >= 80:
        level = "CRITICAL"
    elif risk_points >= 50:
        level = "HIGH"
    elif risk_points >= 25:
        level = "MEDIUM"
    else:
        level = "LOW"

    plc["risk"] = level
    plc["risk_points"] = risk_points
    plc["findings"] = findings
    plc["recommendations"] = [
        "Put ICS/PLC on separate VLAN (segmentation).",
        "Allowlist Modbus port (5020) to only operator IPs; block others.",
        "If possible, use a secure gateway/proxy for Modbus (auth + logging).",
        "Keep SSH restricted (key-only, allowlist, non-default user).",
        "Tie detections to incident + IOC pipeline (already implemented).",
    ]

    report = {
        "report_name": "ICS-LAB Risk Report (Mini-Kasirga)",
        "generated_at": generated_at,
        "scope": "192.168.63.0/24",
        "summary": {
            "hosts_up": len(DISCOVERED_HOSTS),
            "highest_risk_asset": plc["ip"],
            "highest_risk_level": plc["risk"],
        },
        "assets": assets,
        "evidence": {
            "nmap_ping_sweep": "discovery.gnmap output (manual imported)",
            "nmap_port_scan": "plc_ports.gnmap output (manual imported)",
        }
    }

    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    # Markdown export (for jury)
    md = []
    md.append(f"# ICS-LAB Risk Report (Mini-Kasirga)\n")
    md.append(f"- Generated at: {generated_at}\n")
    md.append(f"- Scope: 192.168.63.0/24\n")
    md.append(f"- Hosts up: {len(DISCOVERED_HOSTS)}\n")
    md.append(f"- Highest risk asset: **{plc['ip']}** ({plc['risk']}, points={risk_points})\n\n")

    md.append("## Discovered hosts\n")
    for a in assets:
        md.append(f"- {a['ip']} — {a['note']}\n")
    md.append("\n## PLC/SOC asset findings (192.168.63.131)\n")
    for fnd in findings:
        if fnd["type"] == "open_port":
            meaning = fnd.get("meaning", "")
            md.append(f"- Open port: {fnd['port']}/{fnd['proto']} ({fnd.get('service_guess','')}) {('- '+meaning) if meaning else ''} — +{fnd['risk_points']} pts\n")
        else:
            md.append(f"- {fnd['type']}: {fnd['detail']} — +{fnd['risk_points']} pts\n")

    md.append("\n## Recommendations\n")
    for r in plc["recommendations"]:
        md.append(f"- {r}\n")

    with open(OUT_MD, "w", encoding="utf-8") as f:
        f.write("".join(md))

    print(f"[+] wrote {OUT_JSON}")
    print(f"[+] wrote {OUT_MD}")

if __name__ == "__main__":
    main()
