# Meshell (Meshtastic Shell) a Linux Terminal via Meshtastic network

A service that can be started on a Linux system with meshtastic node attached via serial interface. It creates a virtual terminal and provides a given remote node ability to run commands with it.

## Features

- Connects to Meshtastic node via serial port
- Listens for messages from a specified remote node
- Authenticates message with given public key
- Routes messages between the remote Meshtastic node and virtual terminal in both directions
- Truncates output lines to 200 bytes
- Adds CR character to terminal output if not already present before sending it to the remote node
- Maintains persistent terminal session across commands
- Supports asynchronous communication in both directions
- Handles interactive commands like sudo with password prompts
- Implements proper terminal I/O with pty for full shell capabilities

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
- pty module (usually included with Python)

## Setup

```bash
# Create virtual environment
python3 -m venv .venv

# Activate virtual environment
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```
