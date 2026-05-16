# -*- coding: utf-8 -*-
# mfrc522.py — MicroPython SPI-driver til NXP MFRC522

from machine import SPI, Pin
import time


class MFRC522:

    # ── Statuskoder ───────────────────────
    OK  = 0
    ERR = 2

    # ── Register-adresser ─────────────────
    CommandReg    = 0x01  # PCD-kommandostyring
    CommIEnReg    = 0x02  # Interrupt-aktivering
    CommIrqReg    = 0x04  # Interrupt-statusbits
    ErrorReg      = 0x06  # Fejlstatus
    FIFODataReg   = 0x09  # FIFO ind/ud
    FIFOLevelReg  = 0x0A  # Bytes i FIFO
    BitFramingReg = 0x0D  # Bit-framing
    ModeReg       = 0x11  # Driftstilstand
    TxControlReg  = 0x14  # TX-pin styring
    TxAutoReg     = 0x15  # Automatisk TX
    TModeReg      = 0x2A  # Timer (øvre)
    TPrescalerReg = 0x2B  # Timer prescaler
    TReloadRegH   = 0x2C  # Timer reload høj
    TReloadRegL   = 0x2D  # Timer reload lav

    # ── PCD-kommandoer ────────────────────
    PCD_IDLE       = 0x00  # Stop kommando
    PCD_TRANSCEIVE = 0x0C  # Send + modtag
    PCD_RESET      = 0x0F  # Software reset
    PICC_REQIDL    = 0x26  # REQA (ISO 14443A)

    def __init__(self, spi_id, sck, mosi, miso, cs, rst, baudrate=1_000_000):
        self.cs  = Pin(cs,  Pin.OUT, value=1)   # høj = inaktiv
        self.rst = Pin(rst, Pin.OUT, value=0)
        time.sleep_ms(10)
        self.rst.value(1)
        time.sleep_ms(10)
        self.spi = SPI(spi_id, baudrate=baudrate, polarity=0, phase=0,
                       sck=Pin(sck), mosi=Pin(mosi), miso=Pin(miso))
        self._init()

    # ── SPI hjælpefunktioner ──────────────

    def _write(self, reg, val):
        """Skriv én byte til register."""
        self.cs.value(0)
        self.spi.write(bytes([(reg << 1) & 0x7E, val]))
        self.cs.value(1)

    def _read(self, reg):
        """Læs én byte fra register."""
        self.cs.value(0)
        self.spi.write(bytes([((reg << 1) & 0x7E) | 0x80]))
        v = self.spi.read(1)
        self.cs.value(1)
        return v[0]

    def _set(self, reg, mask):
        """Sæt bits via OR."""
        self._write(reg, self._read(reg) | mask)

    def _clr(self, reg, mask):
        """Ryd bits via AND NOT."""
        self._write(reg, self._read(reg) & ~mask)

    def _init(self):
        """Konfigurér RC522 til standarddrift."""
        self._write(self.CommandReg,    self.PCD_RESET)
        self._write(self.TModeReg,      0x80)   # TAuto=1
        self._write(self.TPrescalerReg, 0xA9)   # ~25ms timeout
        self._write(self.TReloadRegH,   0x03)
        self._write(self.TReloadRegL,   0xE8)
        self._write(self.TxAutoReg,     0x40)   # 100% ASK
        self._write(self.ModeReg,       0x3D)   # CRC preset 0x6363
        self._set(self.TxControlReg,    0x03)   # Aktiver TX1+TX2

    # ── Kommunikation ─────────────────────

    def _transceive(self, data):
        """Send data og modtag svar. Returnerer (status, bytes)."""
        self._write(self.CommIEnReg,  0xF7)
        self._clr(self.CommIrqReg,   0x80)
        self._set(self.FIFOLevelReg, 0x80)   # flush FIFO

        self._write(self.CommandReg, self.PCD_IDLE)
        for b in data:
            self._write(self.FIFODataReg, b)

        self._write(self.CommandReg, self.PCD_TRANSCEIVE)
        self._set(self.BitFramingReg, 0x80)   # start sending

        i = 2000
        while True:
            n = self._read(self.CommIrqReg)
            i -= 1
            if not (i and not (n & 0x01) and not (n & 0x30)):
                break

        self._clr(self.BitFramingReg, 0x80)

        if not i or self._read(self.ErrorReg) & 0x1B:
            return self.ERR, []

        n = self._read(self.FIFOLevelReg)
        return self.OK, [self._read(self.FIFODataReg) for _ in range(n)]

    # ── Kortlæsning ───────────────────────

    def read_uid(self):
        """
        Forsøg at læse UID fra kort i feltet.
        Returnerer hex-streng (fx 'A1B2C3D4') eller None.
        """
        # Trin 1: REQA — er der et kort?
        self._write(self.BitFramingReg, 0x07)
        status, _ = self._transceive([self.PICC_REQIDL])
        if status != self.OK:
            return None

        # Trin 2: Anti-collision — hent UID
        self._write(self.BitFramingReg, 0x00)
        status, data = self._transceive([0x93, 0x20])
        if status != self.OK or len(data) != 5:
            return None

        # Trin 3: BCC-validering (XOR af byte 0-3)
        chk = 0
        for b in data[:4]:
            chk ^= b
        if chk != data[4]:
            return None

        return ''.join(f'{b:02X}' for b in data[:4])
