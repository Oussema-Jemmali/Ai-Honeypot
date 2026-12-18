# 🛡️ AI-Powered Honeypot

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/LLM-Ollama-purple" />
  <img src="https://img.shields.io/badge/Framework-Flask-black?logo=flask" />
  <img src="https://img.shields.io/badge/Database-SQLite-blue?logo=sqlite" />
  <img src="https://img.shields.io/badge/Status-Completed-success" />
</p>

<p align="center">
  An AI-powered multi-service honeypot designed to simulate realistic systems, capture attacker interactions, and analyze suspicious behavior through intelligent logging and attacker profiling.
</p>

---

## 🔍 Overview

This project implements a multi-service honeypot environment that simulates vulnerable-looking services to attract and monitor potential attackers.

It integrates a locally hosted Large Language Model (LLM) through **Ollama** to generate contextual and realistic shell responses. All interactions are recorded in an SQLite database and presented through a Flask-based dashboard.

The system also performs attacker profiling using machine learning techniques to identify patterns in captured activities.

## ✨ Features

- **Multi-Service Honeypot:** Simulated SSH, Telnet, and HTTP services.
- **AI-Powered Shell:** Contextual terminal responses generated using Ollama and the Phi-3 model.
- **Command Simulation & Guardrails:** Controlled fake shell environment without executing attacker commands on the host.
- **Centralized Logging:** Attacker interactions and events stored in SQLite.
- **Web Dashboard:** Visual monitoring and exploration of captured logs.
- **Attacker Profiling:** TF-IDF and K-Means clustering to analyze interaction patterns.
- **Local LLM Integration:** AI processing through a locally hosted Ollama instance.

## 🏗️ Architecture

```text
                  ┌──────────────────────┐
                  │    Attacker (Kali)   │
                  └──────────┬───────────┘
                             │
                ┌────────────▼────────────┐
                │   Honeypot Services     │
                │                         │
                │   SSH | Telnet | HTTP   │
                └────────────┬────────────┘
                             │
                ┌────────────▼────────────┐
                │     AI Fake Shell       │
                │   Ollama + Phi-3 LLM    │
                │       Guardrails        │
                └────────────┬────────────┘
                             │
                ┌────────────▼────────────┐
                │      SQLite DB          │
                │    Event Logging        │
                └────────────┬────────────┘
                             │
                  ┌──────────▼───────────┐
                  │    Flask Dashboard   │
                  │                      │
                  │ Logs & Monitoring    │
                  │ Attacker Profiling   │
                  │   TF-IDF + K-Means   │
                  └──────────────────────┘
```

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core development |
| asyncio | Asynchronous service handling |
| Ollama | Local LLM execution |
| Phi-3 | AI-powered shell responses |
| Flask | Web dashboard |
| SQLite | Event storage |
| Scikit-learn | Attacker profiling |
| TF-IDF | Interaction feature extraction |
| K-Means | Behavioral clustering |
| Ubuntu | Honeypot environment |
| Kali Linux | Controlled attacker testing |

## ⚙️ Requirements

- Ubuntu 22.04 VM (honeypot).
- Kali Linux VM (attacker/testing machine).
- Python 3.10 or later.
- Ollama installed and running.
- Phi-3 model downloaded.
- At least 4 GB RAM for the honeypot VM (recommended minimum).

## 🚀 Installation

### 1. Clone the repository

```bash
git clone https://github.com/Oussema-Jemmali/Ai-Honeypot.git
cd ai-honeypot
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure the application

```bash
cp config.example.yaml config.yaml
```

Edit `config.yaml` according to your environment and configuration requirements.

### 5. Install and start Ollama

Install Ollama, then download the Phi-3 model:

```bash
ollama pull phi3
```

Make sure the Ollama service is running and accessible using the host configured in `config.yaml`.

## ▶️ Usage

Start the honeypot application:

```bash
python -m honeypot.main
```

Once running, the honeypot services can receive controlled test interactions, while the dashboard provides access to captured events and attacker profiling.

Check `config.yaml` for the configured service ports and dashboard address.

## 📁 Project Structure

```text
honeypot/
├── main.py          # Application entry point
├── db.py            # SQLite event logging
├── services/        # SSH, Telnet and HTTP services
├── ai/              # Ollama integration and guardrails
├── dashboard/       # Flask dashboard
└── ml/              # Attacker profiling
tests/               # Automated tests
```

## 📊 Project Status

| Phase | Description | Status |
|---|---|---|
| Phase 1 | Environment, asyncio server, configuration and database | ✅ |
| Phase 2 | SSH, Telnet and HTTP services | ✅ |
| Phase 3 | LLM integration and guardrails | ✅ |
| Phase 4 | Dashboard and attacker profiling | ✅ |
| Phase 5 | Testing and isolation checks | ✅ |
| Phase 6 | Final documentation and report | ✅ |

## 👥 Team

- **Jemmali Oussema**
- **Mzoughi Fatma**

## ⚠️ Disclaimer

This project is developed for educational and cybersecurity research purposes.

Deploy and test the honeypot only in an isolated, authorized environment. Do not expose experimental services to production networks or the public internet without appropriate security controls.

---

<p align="center">
  <b>AI Honeypot — Observe. Capture. Analyze.</b>
</p>
