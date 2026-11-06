# Meshell - Meshtastic Terminal Router

A service that creates a virtual terminal and connects it to a Meshtastic node via USB.

## Features

- Connects to Meshtastic node via serial port
- Listens for messages from a specified remote node
- Verifies message integrity with public key
- Routes messages between the remote Meshtastic node and virtual terminal in both directions
- Truncates messages to 200 bytes max
- Adds CR character to terminal output if not already present before sending it to the remote node

## Usage

```bash
python3 meshell.py --port /dev/ACM0 --node 12345678 --key abcdef12345678
```

## Arguments

- `--port`: Serial port for Meshtastic (e.g., /dev/ACM0)
- `--node`: Remote node ID
- `--key`: Remote node public key

## Requirements

- Python 3.6+
- meshtastic library
- pyserial library

## Setup

```bash
# Create virtual environment
python3 -m venv .venv

# Activate virtual environment
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```
