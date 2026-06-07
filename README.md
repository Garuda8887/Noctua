# Noctua 🦉

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

![Noctua Interactive Graph UI](assets/screenshot.png)

**Noctua** is an offline, AI-powered Attack Surface Management (ASM) and pentesting tool. It parses Nmap scans (or actively scans subnets for you), enriches the data against live vulnerability feeds, identifies exploit paths using local LLMs (Ollama), and generates stunning interactive HTML network maps—all without ever sending your sensitive network topologies to the cloud.

## Features
- **Deterministic Intelligence Engine**: Instantly flags End-of-Life (EOL) software, Default Credentials, and Known Exploited Vulnerabilities (KEVs).
- **LLM Attack Synthesis**: Uses a local Ollama instance to synthesize vulnerabilities into readable attack narratives. Map-Reduce chunking handles enterprise networks gracefully.
- **Interactive Network Graph**: Automatically exports a `vis-network.js` graph of your `TRUST` and `SHARES` paths directly into the offline HTML report.
- **Offline & Private**: Built specifically for air-gapped or confidential pentest engagements. 

## Quick Start (Docker)

The fastest way to run Noctua is via Docker Compose:

```bash
git clone https://github.com/yourusername/noctua.git
cd noctua
docker compose up -d
docker compose exec noctua noctua --help
```

## Manual Installation

Ensure you have **Nmap** installed on your system.

```bash
git clone https://github.com/yourusername/noctua.git
cd noctua
pip install -e .
```

Ensure you have [Ollama](https://ollama.ai/) installed and running locally on `localhost:11434`.

## Usage

1. **Update Offline Databases**
   Pull the latest CISA KEV and End-of-Life databases locally.
   ```bash
   noctua update
   ```

2. **Run a Scan**
   Run an asynchronous Nmap scan and ingest the results automatically.
   ```bash
   noctua scan 10.0.0.0/24 --profile stealth
   ```
   *(Or import an existing XML: `noctua import scan.xml`)*

3. **Verify Vulnerabilities**
   Simulate authenticated access against flagged default credentials.
   ```bash
   noctua deepscan
   ```

4. **Generate the Executive Report**
   Render the final Interactive HTML graph and AI attack narrative.
   ```bash
   noctua report --output my_network.html
   ```

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md) for details on how to write new Intelligence Pipeline modules!
