# LLM-ID — LLM-Assisted Intrusion Detection System

A local, LLM-assisted host intrusion detection system (IDS) for Windows. LLM-ID monitors Sysmon events, detects suspicious processes with deterministic rules, and uses a local Qwen model (served by Ollama) to investigate alerts from system and network telemetry. It produces structured risk assessments and stores alert history in SQLite.

Everything runs locally: no telemetry leaves the machine, and the web interface binds only to `127.0.0.1`.

**Tech stack:** Python · Qwen (via Ollama) · Sysmon · SQLite

## Features

- **Sysmon monitoring:** reads the `Microsoft-Windows-Sysmon/Operational` log (Event ID 1, process creation) and normalizes each event.
- **Deterministic detection:** transparent rules flag suspicious processes before any LLM call, so the model only sees events worth investigating.
- **LLM-assisted investigation:** a Qwen tool-calling loop investigates each alert with read-only tools: Sysmon process history, running processes, active network connections, stored alerts, and a PowerShell `-EncodedCommand` decoder.
- **Structured risk assessment:** a reproducible risk score (0–100) and severity, plus a validated JSON assessment from the model.
- **Alert history in SQLite:** alerts are deduplicated and stored in `alerts.db`.
- **CLI and web interfaces:** continuous monitoring, a conversational CLI analyst, and a localhost browser chat.

## Pipeline

```text
Sysmon Event ID 1 -> normalized event -> deterministic rules -> risk score
  -> Qwen tool loop (system + network telemetry) -> JSON assessment -> SQLite
```

## Detection rules

| Rule ID | Detection | Severity | MITRE ATT&CK |
|---|---|---|---|
| `LLMID-PS-001` | PowerShell started with `-enc` / `-EncodedCommand` | high (80) | T1059.001, T1027 |
| `LLMID-LOL-001` | `mshta.exe` given remote or script content | high (75) | T1218.005 |
| `LLMID-LOL-002` | `rundll32.exe` proxy-execution pattern | high (75) | T1218.011 |

## Risk scoring

`risk_engine.py` computes a reproducible score:

- Base score: the highest-scoring matched rule.
- +5 per additional distinct rule (max +15).
- +10 when the process runs at High or System integrity.
- Capped at 100. Severity: critical ≥ 90, high ≥ 70, medium ≥ 40, otherwise low.

## Components

| File | Role |
|---|---|
| `main.py` | Continuous automatic Sysmon monitoring (CLI). |
| `interactive_agent.py` | Conversational Qwen analyst connected to the IDS engines (CLI). |
| `web_agent.py` | Localhost browser chat connected to the same analyst and tools. |
| `ids_agent.py` | Qwen tool loop that investigates an alert and returns a JSON assessment. |
| `sysmon_reader.py` | Reads and normalizes Sysmon events. |
| `detection_engine.py` | Scans recent normalized events with the deterministic rules. |
| `rules.py` | Transparent process-detection rules. |
| `risk_engine.py` | Reproducible risk scoring. |
| `investigation_tools.py` | Read-only process, network, event and alert tools. |
| `storage.py` | SQLite alert history (`alerts.db`). |
| `models.py` | Normalized `SecurityEvent` model. |

## Requirements

- Windows with [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) installed
- Python 3.10+
- [Ollama](https://ollama.com) with a Qwen 3 model
- An Administrator terminal (reading the Sysmon log requires elevation)

## Setup

### 1. Open an Administrator terminal

Open Start, search for **PowerShell**, right-click it, and select **Run as administrator**. Run the remaining commands from that window unless a step says otherwise.

### 2. Get the project and install dependencies

```powershell
git clone https://github.com/11icy-jpg/LLM-ID.git
cd LLM-ID
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 3. Install Ollama and download the model

```powershell
irm https://ollama.com/install.ps1 | iex
```

Close and reopen the Administrator PowerShell window, return to the project folder, then pull the model:

```powershell
ollama pull qwen3:8b
```

The default model is `qwen3:8b`. To use a lighter model on a small machine, pull it and set `IDS_MODEL`:

```powershell
ollama pull qwen3:1.7b
$env:IDS_MODEL = "qwen3:1.7b"
```

Ollama normally starts automatically on Windows. Check with `ollama list`; if the API is not running, start `ollama serve` in another terminal and leave it open.

### 4. Verify access to Sysmon

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 |
  Select-Object TimeCreated, Id, ProviderName
```

If the log cannot be found, check that Sysmon is installed and its log is enabled:

```powershell
Get-Service Sysmon, Sysmon64 -ErrorAction SilentlyContinue
Get-WinEvent -ListLog "*Sysmon*" | Select-Object LogName, IsEnabled, RecordCount
```

## Usage

### Conversational analyst (CLI)

```powershell
.\.venv\Scripts\python.exe interactive_agent.py
```

Ask naturally, for example:

```text
Can you check my computer for suspicious activity?
```

For a broader investigation:

```text
Please perform a broader security investigation. Scan recent Sysmon events, inspect running processes and active network connections, and check stored alert history. Clearly distinguish confirmed evidence from limitations.
```

Real engine execution is shown with lines such as:

```text
[ENGINE] run_intrusion_detection_scan(...)
[ENGINE] inspect_running_processes(...)
[ENGINE] inspect_network_connections(...)
[ENGINE] get_alert_history(...)
```

If no `[ENGINE]` line appears, the model discussed or recommended an action but did not execute that engine. Type `exit` to quit.

### Browser chat (web)

```powershell
.\.venv\Scripts\python.exe web_agent.py
```

It opens `http://127.0.0.1:8765` automatically. The server binds only to localhost, so it is not exposed to other computers on the network. On Windows, the launcher requests elevation through the standard UAC prompt so it can read the protected Sysmon log; approve it to enable full scans.

### Continuous monitoring

```powershell
.\.venv\Scripts\python.exe main.py
```

New Sysmon process events are normalized and checked automatically. Only events matching a rule are sent to Qwen for investigation. Stop with `Ctrl+C`.

### Harmless detection test

While `main.py` is running, run this in another PowerShell window:

```powershell
$text = 'Write-Output "LLM IDS integration test"'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text))
powershell.exe -EncodedCommand $encoded
```

Expected flow:

```text
Sysmon event -> normalization -> encoded-PowerShell rule -> Qwen decoder tool
-> structured assessment -> SQLite alert
```

Encoding is suspicious evidence, but it does not by itself prove malicious intent. The decoded test command only writes text.

### Test the agent without monitoring

```powershell
.\.venv\Scripts\python.exe ids_agent.py
```

Runs the built-in sample event through the Qwen tool loop.

### View stored alerts

```powershell
.\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('alerts.db'); print(c.execute('SELECT id, created_at, host, user, risk_score FROM alerts ORDER BY id DESC LIMIT 10').fetchall())"
```

### Run the tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## Interpreting results

A successful scan with zero rule matches means the configured rules did not match the examined events. It does not prove the computer is free of threats: the scan covers recent Sysmon Event ID 1 process-creation events and the rules in `rules.py`.

An authorization or collection error means the events were not examined. Run as Administrator and verify Sysmon access before drawing a security conclusion.
