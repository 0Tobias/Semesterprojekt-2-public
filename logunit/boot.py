# -*- coding: utf-8 -*-
# boot.py — køres før main.py ved opstart

import network
import time
import config


def connect_wifi():
    wlan = network.WLAN(network.STA_IF)
    wlan.active(True)

    if wlan.isconnected():
        print(f"[WiFi] Forbundet — IP: {wlan.ifconfig()[0]}")
        return True

    print(f"[WiFi] Forbinder til '{config.WIFI_SSID}' ", end="")
    wlan.connect(config.WIFI_SSID, config.WIFI_PASSWORD)

    for _ in range(20):
        if wlan.isconnected():
            print(f"\n[WiFi] OK — IP: {wlan.ifconfig()[0]}")
            return True
        print(".", end="")
        time.sleep(1)

    print("\n[WiFi] FEJL — tjek SSID/adgangskode i config.py")
    return False


if not connect_wifi():
    import machine
    print("[WiFi] Genstarter om 5 sekunder ...")
    time.sleep(5)
    machine.reset()
