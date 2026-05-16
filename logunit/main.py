# -*- coding: utf-8 -*-
# main.py — hoved-loop for RFID-logunit

import time
import urequests
import ujson
from machine import Pin
from mfrc522 import MFRC522
import config

# ── LED-pins ──────────────────────────────
# Flowdiagram → "Blink grønt LED 3x" og "Rød LED 2.5s"
green = Pin(config.LED_GREEN, Pin.OUT, value=0)
red = Pin(config.LED_RED,   Pin.OUT, value=0)


def blink_green():
    """3x grønt blink — godkendt."""
    for _ in range(3):
        green.value(1)
        time.sleep_ms(200)
        green.value(0)
        time.sleep_ms(200)


def solid_red(ms=2500):
    """Konstant rødt — fejl eller ukendt kort."""
    red.value(1)
    time.sleep_ms(ms)
    red.value(0)


# ── Logging ───────────────────────────────
# Flowdiagram → "Log: BOOT", "Log: SCAN_OK", "Log: SCAN_FAIL", "Log: UNKNOWN_CARD", "Log: CARD_REGISTERED"

_HEADERS = {
    "Content-Type": "application/json",
    "Accept":       "application/json",
    "X-Device-Key": config.DEVICE_API_KEY,
}


def log(level, event, **details):
    """
    Log en hændelse:
    1. Print til Thonny-terminal
    2. Send til backend /api/log — lagres på VM, ikke på ESP32
    """
    entry = {"unit": config.UNIT_ID, "level": level, "event": event}
    if details:
        entry.update(details)

    info = " ".join(f"{k}={v}" for k, v in details.items())
    print(f"[{level}] {event}" + (f" {info}" if info else ""))

    try:
        r = urequests.post(
            config.LOG_URL,
            data=ujson.dumps(entry),
            headers=_HEADERS,
        )
        r.close()
    except Exception as e:
        print(f"[LOG] {e}")


# ── API-scan ──────────────────────────────
# Flowdiagram → "Send POST /api/scan"

def send_scan(uid):
    """Send UID til backend. Returnerer (ok, body)."""
    payload = ujson.dumps({
        "uid":      uid,
        "class_id": config.CLASS_ID,
        "unit_id":  config.UNIT_ID,
    })
    try:
        r = urequests.post(config.API_URL, data=payload, headers=_HEADERS)
        status = r.status_code
        body = ujson.loads(r.text) if r.text else {}
        r.close()
        return status == 200 and body.get("ok"), body
    except Exception as e:
        return False, {"error": str(e)}


# ── Initialiser RC522 ─────────────────────
# Flowdiagram → "Initialiser RC522 RFID-læser" → "Log: BOOT"  (WiFi/boot sker i boot.py inden main.py starter)
print("[RFID] Initialiserer RC522 ...")

try:
    reader = MFRC522(
        spi_id=config.SPI_ID,
        sck=config.SPI_SCK, mosi=config.SPI_MOSI,
        miso=config.SPI_MISO, cs=config.SPI_CS,
        rst=config.RST_PIN,
    )
    version = reader._read(0x37)
    if version in (0x91, 0x92):
        log("INFO", "BOOT", chip=f"0x{version:02X}",
            class_id=config.CLASS_ID, unit=config.UNIT_ID)
    else:
        log("WARN", "BOOT_UNKNOWN_CHIP", chip=f"0x{version:02X}")
except Exception as e:
    log("ERROR", "BOOT_FAIL", error=str(e))
    raise

print(
    f"[MAIN] Venter på kort (class_id={config.CLASS_ID}, cooldown={config.COOLDOWN}s)")

# ── Hoved-loop ────────────────────────────
# Flowdiagram → "Kort detekteret?" → "Cooldown OK?" → "Send POST /api/scan" → "Svar: ok = true?" → "Blink grønt LED 3x" / "Rød LED 2.5s" → log
last_uid = None
last_time = 0

while True:
    uid = reader.read_uid()
    now = time.ticks_ms()

    if uid:
        # Samme kort inden for cooldown-perioden ignoreres
        cooldown_ok = time.ticks_diff(now, last_time) > config.COOLDOWN * 1000

        if uid != last_uid or cooldown_ok:
            ok, body = send_scan(uid)

            if ok:
                # Godkendt — blink grønt og log til backend
                blink_green()
                log("INFO", "SCAN_OK",
                    uid=uid,
                    student=body.get("name", ""),
                    registered=body.get("registered", False))
            else:
                # Afvist (ukendt kort eller serverfejl) — rød LED og log fejl
                solid_red()
                log("WARN", "SCAN_FAIL",
                    uid=uid,
                    error=body.get("error", "ukendt"))

            last_uid = uid
            last_time = now
        else:
            print(f"[RFID] Ignoreret (cooldown): {uid}")

    time.sleep_ms(150)
