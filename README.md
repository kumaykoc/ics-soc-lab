# ics-soc-lab
# ICS SOC Lab – Detection & Campaign Correlation Platform

## Overview

This project is a **simulated Industrial Control System (ICS) Security Operations Center (SOC)** designed to detect, correlate, and respond to cyber attacks targeting OT environments.

It combines **network-based detection (Suricata)** with **custom incident correlation logic** to build multi-stage attack campaigns.

---

## Architecture

### Components

* **ICS Simulator**

  * Generates realistic PLC attack scenarios
  * Outputs incidents as JSON

* **Suricata IDS**

  * Monitors network traffic (TCP 5020 – Modbus-like)
  * Generates alerts based on custom ICS rules

* **Incident Collector**

  * Normalizes events into a unified incident format

* **Campaign Builder**

  * Groups incidents by attacker IP
  * Maps events to ICS kill chain stages
  * Calculates risk scores
  * Detects multi-stage attacks

* **Response Engine**

  * Integrates with:

    * Fail2ban
    * iptables
  * Tracks automated defensive actions

* **Dashboard (Flask)**

  * Visualizes:

    * Incidents
    * Campaigns
    * Risk levels
    * Attack timelines

---

## Data Flow

```
Network Attack / ICS Event
        ↓
Suricata Alert / Simulator Event
        ↓
Incident JSON (/soc/incidents)
        ↓
Campaign Builder
        ↓
Risk Scoring + Stage Mapping
        ↓
Dashboard Visualization
```

---

## Example Campaign Output

```json
{
  "src_ip": "192.168.63.52",
  "type_counts": {"ssh_bruteforce": 6},
  "stage": "Initial Access",
  "risk": "MEDIUM",
  "risk_score": 44
}
```

---

## Detection Logic

### ICS Kill Chain Mapping

| Event Type        | Stage          |
| ----------------- | -------------- |
| ssh_bruteforce    | Initial Access |
| ics_port_activity | Discovery      |
| ics_modbus_write  | Execution      |
| ics_illegal_write | Impact         |
| ics_safety_trip   | Impact         |

---

## Current Status

* ICS simulation:  Working
* Incident pipeline:  Working
* Campaign correlation:  Working
* Risk scoring:  Working
* Dashboard:  Workin

---

## Known Issue

Suricata successfully loads rules but does not generate alerts:

* Rules loaded: ✅
* Traffic observed: ✅
* Alerts generated: ❌

This is currently being investigated (likely related to interface capture or packet matching conditions).

---

## Tech Stack

* Python
* Suricata
* Flask
* Fail2ban
* iptables
* Linux (Raspberry Pi)

---

## Goal

To simulate a realistic **ICS SOC environment** capable of:

* Detecting OT-specific attacks
* Correlating events into campaigns
* Scoring risk
* Demonstrating automated response

---

## Future Improvements

* Accurate Modbus protocol detection
* Multi-stage attack visualization
* MITRE ATT&CK ICS alignment
* Alert enrichment
* Threat intelligence integration

---
