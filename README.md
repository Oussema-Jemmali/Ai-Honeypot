# AI Honeypot

A multi-service honeypot (SSH, Telnet, HTTP) that uses a local LLM (Ollama)
to generate realistic shell responses, logs every attacker action to SQLite,
and displays results on a Flask dashboard.

> ⚠️ **Educational project.** Run only inside an isolated lab (Host-Only network).
> Never expose this honeypot to the internet.

## Features
- Fake SSH, Telnet and HTTP services (asyncio)
- AI-driven fake shell (Ollama + guardrails)
- SQLite event logging
- Flask dashboard
- Attacker profiling (TF-IDF + K-Means)

## Architecture
Attacker (Kali) → Fake services (Python) → SQLite → Flask dashboard
                          ↓
                    Ollama LLM

## Requirements
- Ubuntu 22.04 VM (honeypot), Kali Linux VM (attacker)
- Python 3.10+
- Ollama with the `phi3` model
- 4 GB RAM minimum for the honeypot VM

## Installation
```bash
git clone git@github.com:<your-user>/ai-honeypot.git
cd ai-honeypot
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp config.example.yaml config.yaml    # then edit if needed
```

## Usage
```bash
python -m honeypot.main
```

## Project structure
```text
honeypot/
├── main.py          # entry point
├── db.py            # SQLite logging
├── services/        # SSH, Telnet, HTTP
├── ai/              # Ollama integration + guardrails
├── dashboard/       # Flask app
└── ml/              # attacker profiling
tests/               # pytest tests
```

## Roadmap
- [x] Phase 1: VMs, asyncio base server, config, DB
- [ ] Phase 2: SSH, Telnet, HTTP services
- [ ] Phase 3: LLM integration + guardrails
- [ ] Phase 4: Dashboard + ML profiling
- [ ] Phase 5: Tests + isolation checks
- [ ] Phase 6: Final report

## Team
- Name 1
- Name 2

## Disclaimer
For educational use in an isolated environment only.
