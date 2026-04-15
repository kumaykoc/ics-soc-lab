#!/usr/bin/env python3
import os, json, time, random, threading
from datetime import datetime

from pymodbus.server import StartTcpServer
from pymodbus.datastore import (
    ModbusServerContext,
    ModbusDeviceContext,
    ModbusSequentialDataBlock,
)

PLC_PORT = 5020

# HR map
TEMP_ADDR = 0
PRESSURE_ADDR = 1
SETPOINT_ADDR = 2
MOTOR_ADDR = 3

SETPOINT_MIN = 0
SETPOINT_MAX = 100

INC_DIR = "/soc/incidents"

STATE = {"temp": 0, "pressure": 0, "setpoint": 0, "motor": 0}
LOCK = threading.Lock()


def write_incident(kind: str, detail: dict) -> None:
    day = datetime.now().strftime("%Y%m%d")
    outdir = os.path.join(INC_DIR, day)
    os.makedirs(outdir, exist_ok=True)
    incident_id = f"plc-{kind}-{int(time.time())}"
    payload = {
        "incident_id": incident_id,
        "timestamp": datetime.now().isoformat(),
        "source": "plc_simulator",
        "type": kind,
        "detail": detail,
    }
    path = os.path.join(outdir, f"incident-{incident_id}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print(f"[+] PLC incident saved: {path}")


class StateHR(ModbusSequentialDataBlock):
    """
    Backed by STATE. This MUST be the HR block used by the server.
    """

    def getValues(self, address, count=1):
        # DEBUG (comment out later)
        # print("[DBG] HR.getValues", address, count)

        out = []
        with LOCK:
            for i in range(count):
                a = address + i
                if a == TEMP_ADDR:
                    out.append(int(STATE["temp"]))
                elif a == PRESSURE_ADDR:
                    out.append(int(STATE["pressure"]))
                elif a == SETPOINT_ADDR:
                    out.append(int(STATE["setpoint"]))
                elif a == MOTOR_ADDR:
                    out.append(int(STATE["motor"]))
                else:
                    out.append(0)
        return out

    def setValues(self, address, values):
        # DEBUG (comment out later)
        # print("[DBG] HR.setValues", address, values)

        # allow only setpoint write
        if address != SETPOINT_ADDR or len(values) != 1:
            write_incident(
                "ics_illegal_write",
                {"address": int(address), "values": list(map(int, values)), "allowed_only": SETPOINT_ADDR},
            )
            return

        sp = int(values[0])
        if sp < SETPOINT_MIN or sp > SETPOINT_MAX:
            write_incident(
                "ics_setpoint_out_of_range",
                {"address": int(address), "value": sp, "min": SETPOINT_MIN, "max": SETPOINT_MAX},
            )
            return

        with LOCK:
            STATE["setpoint"] = sp

        write_incident("ics_setpoint_changed", {"address": int(address), "value": sp})


def plc_loop():
    last_trip = 0.0
    while True:
        temp = random.randint(20, 80)
        pressure = random.randint(30, 120)

        with LOCK:
            sp = int(STATE["setpoint"])

        motor = 1 if sp > 0 else 0

        # safety trip if pressure high
        if pressure > 110:
            motor = 0
            if time.time() - last_trip > 10:
                write_incident(
                    "ics_safety_trip",
                    {
                        "reason": "pressure_high",
                        "pressure": int(pressure),
                        "threshold": 110,
                        "action": "motor_forced_off",
                        "setpoint": int(sp),
                    },
                )
                last_trip = time.time()

        with LOCK:
            STATE["temp"] = temp
            STATE["pressure"] = pressure
            STATE["motor"] = motor

        time.sleep(1)


def main():
    print("[DBG] plc.py loaded:", __file__)

    hr_block = StateHR(0, [0] * 20)

    # IMPORTANT: device_id=1
    device = ModbusDeviceContext(hr=hr_block)
    # In pymodbus 3.x, ModbusServerContext expects a dict-like of devices when not single?
    # We'll use single=False and pass explicit device_id mapping.
    context = ModbusServerContext(devices={1: device}, single=False)

    threading.Thread(target=plc_loop, daemon=True).start()

    print(f"[*] PLC simulator listening on 0.0.0.0:{PLC_PORT}")
    StartTcpServer(context=context, address=("0.0.0.0", PLC_PORT))


if __name__ == "__main__":
    main()

