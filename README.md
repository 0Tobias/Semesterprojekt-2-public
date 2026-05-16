# Fremmøde Protokol — Semesterprojekt 2

Et digitalt fremmøderegistreringssystem til UCN, hvor studerende scanner deres studiekort med en RFID-læser. Systemet logger fremmøde automatisk og giver lærere et webbaseret overblik over tilstedeværelse.

---

## Screenshots

| Login | Overblik |
|---|---|
| ![Login](docs/images/login.png) | ![Overblik](docs/images/overblik.png) |

| Rapporter | Logbog |
|---|---|
| ![Rapporter](docs/images/rapporter.png) | ![Logbog](docs/images/logbog.png) |

---

## Systemarkitektur

```
[ESP32 + RFID-læser]  →  [Flask API (Backend)]  →  [PostgreSQL (Database)]
                                  ↑
                         [Nginx (Frontend)]  ←  [Lærer i browser]
```

Systemet består af tre hoveddele:

| Del | Teknologi | Beskrivelse |
|---|---|---|
| **Frontend** | HTML/CSS/JS + Nginx | Webgrænseflade til lærere og administratorer |
| **Backend** | Python / Flask | REST API — håndterer auth, fremmøde og brugerstyring |
| **Database** | PostgreSQL 16 | Gemmer studerende, klasser, fremmøde og brugere |
| **Logunit** | MicroPython / ESP32-C6 | Fysisk RFID-læser der scanner studiekort |

---

## Krav

- [Docker](https://www.docker.com/) og Docker Compose
- En `.env`-fil (se nedenfor)
- SSL-certifikater i `/etc/letsencrypt` (til HTTPS via Nginx)

---

## Opsætning

### 1. Klon repositoriet

```bash
git clone https://github.com/dit-brugernavn/Semesterprojekt-2.git
cd Semesterprojekt-2
```

### 2. Opret `.env`-fil

Opret en `.env`-fil i projektets rodmappe baseret på følgende skabelon:

```env
# Database
DB_HOST=db
DB_PORT=5432
DB_NAME=fremmoede
DB_USER=postgres
DB_PASSWORD=skift-dette-kodeord

# JWT
JWT_SECRET=skift-til-lang-tilfaeldig-streng

# Enhedsnøgle (skal matche DEVICE_API_KEY i logunit/config.py)
DEVICE_API_KEY=din-enhedsnoegle

# Mail (til password-nulstilling)
MAIL_SERVER=smtp.eksempel.dk
MAIL_PORT=465
MAIL_USE_SSL=true
MAIL_USERNAME=din@email.dk
MAIL_PASSWORD=dit-mail-kodeord
MAIL_FROM=din@email.dk
MAIL_FROM_NAME=Fremmøde Protokol
```

### 3. Start systemet

```bash
docker-compose up --build
```

Systemet er tilgængeligt på `https://localhost` (eller serverens IP/domæne).

---

## Logunit (ESP32 RFID-læser)

Logunitten kører MicroPython på en ESP32-C6 Beetle med en MFRC522 RFID-læser.

### Konfiguration

Rediger `logunit/config.py`:

```python
WIFI_SSID     = "dit-netværk"
WIFI_PASSWORD = "din-adgangskode"
API_URL        = "https://din-server/api/scan"
LOG_URL        = "https://din-server/api/log"
DEVICE_API_KEY = "din-enhedsnoegle"   # skal matche .env
CLASS_ID       = 1                    # hvilken klasse enheden tilhører
UNIT_ID        = "logunit-1"          # unikt navn for denne enhed
```

### Pin-konfiguration (ESP32-C6 Beetle)

| Signal | Pin |
|---|---|
| SCK | 23 |
| MOSI | 22 |
| MISO | 21 |
| CS | 19 |
| RST | 4 |
| LED grøn | 18 |
| LED rød | 20 |

### Upload til ESP32

Brug [Thonny](https://thonny.org/) til at uploade følgende filer til ESP32'en:

- `logunit/boot.py`
- `logunit/main.py`
- `logunit/config.py`
- `logunit/mfrc522.py`

### Adfærd

- **3x grønt blink** — studerende godkendt og fremmøde registreret
- **Konstant rødt lys (2,5 sek)** — ukendt kort eller serverfejl

---

## Roller og adgang

| Rolle | Adgang |
|---|---|
| `admin` | Fuld adgang — brugerstyring, alle klasser, systemindstillinger |
| `studieadmin` | Brugerstyring, oprettelse af lærere |
| `teacher` | Se og redigere fremmøde for egne klasser |

Nye brugere oprettes via e-mail-invitation fra en admin eller studieadmin.

---

## API-oversigt

Alle endpoints kræver JWT-token i `Authorization: Bearer <token>`-headeren, undtagen:

| Metode | Endpoint | Beskrivelse |
|---|---|---|
| POST | `/api/login` | Log ind og modtag JWT-token |
| POST | `/api/scan` | RFID-scan fra logunit (kræver `X-Device-Key`) |
| POST | `/api/log` | Logbesked fra logunit (kræver `X-Device-Key`) |
| GET | `/api/students` | Hent alle studerende |
| GET | `/api/attendance` | Hent fremmødedata |
| GET | `/api/classes` | Hent klasser |

---

## Sikkerhed

- Adgangskoder hashes med **bcrypt** (cost=12)
- RFID-UID'er gemmes som **SHA-256**-hashes (kan ikke reverse-engineeres)
- JWT-tokens udløber efter **8 timer**
- Logunit autentificeres via en delt **enhedsnøgle** i headeren `X-Device-Key`
- Alle SQL-forespørgsler bruger parameteriserede queries (beskytter mod SQL-injection)

---

## Projektstruktur

```
Semesterprojekt-2/
├── Backend/
│   ├── app.py              # Flask REST API
│   ├── requirements.txt
│   └── Dockerfile
├── Frontend/
│   ├── index.html          # Hovedgrænseflade
│   ├── login.html
│   ├── activate.html       # Kontoaktivering via invitation
│   ├── reset.html          # Password-nulstilling
│   ├── nginx.conf
│   └── Dockerfile
├── Database/
│   └── init.sql            # Databaseskema og seed-data
├── logunit/
│   ├── main.py             # Hoved-loop for RFID-scanning
│   ├── boot.py             # WiFi-opkobling ved opstart
│   ├── config.py           # Konfiguration (netværk, pins, API)
│   └── mfrc522.py          # Driver til MFRC522 RFID-chip
├── docker-compose.yml
├── .env                    # Miljøvariabler (ikke i git)
└── README.md
```