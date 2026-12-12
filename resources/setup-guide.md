# Testing Environment Setup

## Host
- Kali or Parrot VM (or macOS/Linux host) on an isolated network.
- Docker + Docker Compose for running targets locally.

## Targets
- **vuln-bank** — see [../targets/vuln-bank.md](../targets/vuln-bank.md).
- Classic web reps: Zero Web App Security, OWASP Juice Shop, DVWA.

## Proxy / tooling
- Burp Suite Community (or Pro) with the browser proxy configured.
- FoxyProxy for quick toggling.
- Python 3 venv for custom scripts: `python3 -m venv venv && source venv/bin/activate`.

## AI red team tooling (Days 15-16)
- Ollama for a local model to attack safely.
- One of: garak, PyRIT, or promptfoo for automated LLM probing.
