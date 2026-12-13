# NEXORA
### Smart City Emergency Communication and Network Management System

Nexora connects citizens, IoT sensors and emergency departments (Fire, Hospital, Police, Traffic) on one city network, coordinated by a Command Center.

## Features

### Reporting
- **Three report sources:** the website report form, an embedded Google Form, and IoT sensors over MQTT (Mosquitto)
- **Tracking ID** for every report, emailed to the reporter (Google Form) and shown on screen (website)
- **Live tracking** with the tracking ID: Reported → Assigned → On the way → Resolved, shown per department for shared cases
- **Input checks** on the website form and the Google Form (Pakistani mobile number, email, name, location and description)
- **Spam limit:** at most 3 reports per 5 minutes from the same address

### Routing and response
- **Automatic routing:** fire / smoke → Fire, medical → Hospital, accident → Police + Hospital, traffic → Traffic
- **Separate status per department:** on a shared case (e.g. an accident), Police and Hospital each accept and resolve their own part; the case is resolved only when every department has finished
- **Department dashboards** with a strict Accept → Resolve flow, live alerts and alert sound
- **Deadlines and escalation:** each department must accept and resolve its part within a time limit. Missed deadlines are escalated to the Command Center; a case nobody accepts is marked **Expired** but stays on record and can still be accepted late (the citizen is advised to call Rescue 1122 / Police 15)

### Command Center
- **Overview dashboard** (view only): live counts, resolution progress, weekly activity chart, open cases per department, reports by source and system status (MQTT broker, Google Form sync)
- **Departments page:** every registered department account with online status, last login, open / resolved / missed / expired cases, and actions to view cases, rename, reset password, log out, disable / enable and unlock
- **Activity log:** every case update plus account actions (lockouts, disables, password resets, renames)
- **Weekly report:** a one-page summary for any Monday-to-Sunday week (key figures, departments, cases requiring attention, signatures), downloadable as PDF

### Accounts and security
- Passwords stored as **PBKDF2 hashes**
- **Login lockout:** 5 wrong passwords lock the account for 15 minutes (the Command Center can unlock it)
- **Disabled accounts** are logged out at once and cannot log in; accounts are disabled, never deleted, so case history stays complete
- **Profile pop-up** for every user: change display name and password, alert sound on / off, log out
- The Google Form link is protected by a **secret key** and kept in a private file, not on GitHub

### Deadlines
| Emergency | Accept within | Resolve within |
|---|---|---|
| Fire | 3 min | 60 min |
| Accident | 3 min | 45 min |
| Medical | 2 min | 30 min |
| Smoke | 5 min | 60 min |
| Traffic | 10 min | 90 min |

## Network (GNS3)
| VLAN | Use | Subnet |
|---|---|---|
| 10 | Command Center | 10.10.10.0/24 |
| 20 | Police | 10.10.20.0/24 |
| 30 | Hospital | 10.10.30.0/24 |
| 40 | Fire | 10.10.40.0/24 |
| 50 | Traffic | 10.10.50.0/24 |
| 60 | IoT sensors | 10.10.60.0/24 |
| 70 | Nexora server (10.10.70.10) | 10.10.70.0/24 |

- **Router R1:** MikroTik CHR, routing between the 7 VLANs through the core switch (SW-CORE)
- **Firewall:** departments can reach only the server (port 8000), sensors only the MQTT broker (port 1883); departments cannot reach each other
- **QoS:** emergency MQTT traffic marked DSCP 46 so it is sent first
- The first prototype was built in Cisco Packet Tracer. Device configurations are in `configs/`.

## Software
| Part | Technology |
|---|---|
| Backend | Python 3, FastAPI, Uvicorn |
| Database | SQLite (`nexora.db`) |
| Sensor messaging | Mosquitto MQTT broker, paho-mqtt |
| Website and dashboards | HTML, CSS, JavaScript (charts in SVG) |
| Google Form | Google Forms, Google Sheets, Google Apps Script |
| Tools | VS Code, Git and GitHub, DB Browser for SQLite |

## Project structure
```
NEXORA/
├── backend/
│   ├── main.py          FastAPI backend: API, MQTT listener, deadlines, Google Form sync
│   ├── create_db.py     creates the database and staff accounts
│   └── gform_url.txt    Google Form link with secret key (private, not on GitHub)
├── dashboard/
│   ├── index.html       home page
│   ├── report.html      citizen report form
│   ├── track.html       track a report
│   ├── login.html       staff login
│   ├── dashboard.html   department and Command Center dashboards
│   └── style.css
├── configs/             network device configurations
└── nexora.conf          Mosquitto configuration
```

## How to run (Windows)
Install once:
```
py -m pip install fastapi uvicorn paho-mqtt
cd backend
py create_db.py
```
Optional Google Form sync: put your Apps Script web app link (ending in `?key=YOUR_SECRET`) in `backend/gform_url.txt`.

Terminal 1, MQTT broker (PowerShell):
```
cd "C:\Program Files\mosquitto"
.\mosquitto -c C:\NEXORA\nexora.conf -v
```
Terminal 2, backend and website:
```
cd C:\NEXORA\backend
py -m uvicorn main:app --host 0.0.0.0 --port 8000
```
Open **http://localhost:8000** (or **http://10.10.70.10:8000** from the city network). Staff log in at `/login.html`.

Test a sensor alert (from the Mosquitto folder, PowerShell):
```
.\mosquitto_pub -h 127.0.0.1 -t nexora/alerts/fire -m '{\"type\":\"fire\",\"location\":\"Sector 4\",\"severity\":\"high\"}'
```

The database is upgraded automatically when the backend starts, so existing data is kept after updates.

## Known limitations and future work
- MQTT accepts anonymous connections; next step is a broker password and TLS
- The website runs on HTTP; next step is HTTPS
- Sensor alerts were tested over Wi-Fi; next step is sending them through the GNS3 network over a wired link
- Later: map view of incidents, SMS / Telegram alerts to teams, mobile app, router redundancy

## Team
- **Arhama Tariq Awan:** network design (VLANs, routing, firewall, QoS, GNS3)
- **Aiman Farooq:** SERVER: software (MQTT broker, Python backend, database, website and dashboards)

> Student project for the CCN lab, Bahria University Islamabad. A simulation, not connected to real emergency services.
