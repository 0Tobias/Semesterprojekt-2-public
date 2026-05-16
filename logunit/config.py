# -*- coding: utf-8 -*-
# config.py — konfiguration for ESP32-C6 logunit

# ── WiFi ──────────────────────────────────
WIFI_SSID     = "dit-netværk"
WIFI_PASSWORD = "din-adgangskode"

# ── Backend ───────────────────────────────
API_URL        = "https://din-server/api/scan"
LOG_URL        = "https://din-server/api/log"
DEVICE_API_KEY = "skift-denne-nøgle"   # skal matche DEVICE_API_KEY i .env
CLASS_ID       = 1                     # 1=Netværk 2=Indlejrede 3=Programmering 4=Projektstyring 5=Databaser
UNIT_ID        = "logunit-1"           # unik ID for denne fysiske enhed

# ── SPI-pins (ESP32-C6 Beetle) ────────────
SPI_ID   = 1
SPI_SCK  = 23    # Clock
SPI_MOSI = 22    # Master → Slave
SPI_MISO = 21    # Slave → Master
SPI_CS   = 19   # Chip Select
RST_PIN  = 4   # Reset

# ── LED-pins ──────────────────────────────
LED_GREEN = 18  # 3x blink = godkendt
LED_RED   = 20  # konstant = fejl

# ── Cooldown ──────────────────────────────
COOLDOWN = 3    # sekunder før samme kort kan scanne igen
