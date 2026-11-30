#!/usr/bin/env python3
"""
Meshell - Meshtastic Terminal Router
A service that creates a virtual terminal and connects it to a Meshtastic node via USB.
"""
import argparse
import signal
import sys
import os
import subprocess
import time
import select
import pty
import threading
import queue
import base64
from pubsub import pub
from meshtastic.serial_interface import SerialInterface
import errno
import re

# Configuration constants
MAX_MESSAGE_LENGTH = 200
TERMINAL_TIMEOUT = 2.0
SEND_DELAY_SECONDS = 3.0
MESSAGE_QUEUE_MAXSIZE = 25

# Terminal environment configuration
TERMINAL_ENV_VARS = {
    'PS1': '',
    'MESHELL': 'yes',  # This can be used by .bashrc to override preset PS1
    'TERM': 'dumb',    # Use dumb terminal to avoid escape sequences
    'HISTFILE': '/dev/null',  # Disable history file
    'HISTSIZE': '0',   # Disable history size
    'HOME': '/tmp',    # Set a safe home directory
    'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'  # Minimal path
}


class MeshellService:
    """A service that creates a virtual terminal and connects it to a Meshtastic node via USB."""

    def __init__(self, port, node_id, public_key):
        self.port = port
        self.node_id = self.parse_node_id(node_id)
        # Fail closed: an unusable configured key must never mean "skip the check".
        # Invalid input becomes a non-matching 32-byte sentinel instead of None.
        self.public_key = self.normalize_public_key(public_key) or bytes(32)
        self.interface = None
        self.my_node_num = None  # local radio's own nodenum, filled after connect
        self.running = False
        self.terminal_pid = None
        self.terminal_master = None
        self.terminal_slave = None
        self.terminal_process = None
        self.terminal_input_queue = queue.Queue()
        self.terminal_thread = None
        self.input_thread = None
        self.buffer_lock = threading.Lock()
        self.authorized_node_decimal = self.node_id
        self.last_output_time = time.time()
        self.message_buffer = ""
        self.last_command = ""
        # Message queue for outgoing messages
        self.message_queue = queue.Queue(maxsize=MESSAGE_QUEUE_MAXSIZE)
        self.message_sender_thread = None
        self.message_send_lock = threading.Lock()
        # Serial link loss is fatal by design: no auto-reconnect. The reader
        # thread sets this and the main loop exits with a non-zero code.
        self.connection_lost = False

    @staticmethod
    def parse_node_id(node_id_str):
        """Parse node ID, handling decimal and hex formats.

        Precedence rule: an explicit '!' or '0x' prefix (or a string containing
        a-f letters) means HEX; only a bare all-digits string is DECIMAL.
        Otherwise '!00123456' would be misread as decimal 123456 and every DM
        from such a node would be silently rejected as 'unauthorized'.
        """
        s = str(node_id_str).strip()
        if not s:
            return None

        explicit_hex = False
        if s.startswith('!'):
            s, explicit_hex = s[1:], True
        if s.startswith('0x') or s.startswith('0X'):
            s, explicit_hex = s[2:], True
        # Strip any remaining underscores/spaces a user may have typed.
        s = s.replace('_', '')
        if not s:
            return None

        if not explicit_hex and re.fullmatch(r'\d+', s):
            # Bare all-digits => decimal nodenum.
            val = int(s)
        elif re.fullmatch(r'[0-9a-fA-F]+', s):
            val = int(s, 16)
        else:
            return None

        # Meshtastic nodenums are uint32; anything outside the range can never
        # match a real packet's 'from' field.
        if not (0 <= val <= 0xFFFFFFFF):
            return None
        return val

    @staticmethod
    def parse_public_key(public_key_str):
        """Parse the configured public key into raw bytes.

        Accepts hex (with optional spaces/colons/'0x' prefix) or base64.
        Returns exactly 32 bytes (X25519), or None if invalid.
        """
        if not public_key_str:
            return None

        s = public_key_str.strip()
        if s.startswith('0x'):
            s = s[2:]
        cleaned = re.sub(r'[\s:]', '', s)

        # Try hex first (64 hex chars = 32 bytes)
        try:
            key_bytes = bytes.fromhex(cleaned)
            if len(key_bytes) == 32:
                return key_bytes
        except ValueError:
            pass

        # Fall back to base64 (with or without padding)
        try:
            padded = cleaned + '=' * (-len(cleaned) % 4)
            key_bytes = base64.b64decode(padded, validate=True)
            if len(key_bytes) == 32:
                return key_bytes
        except Exception:
            pass

        return None

    def create_terminal(self):
        """Create a pseudo-terminal for shell session."""
        try:
            # Create a pty pair
            self.terminal_master, self.terminal_slave = pty.openpty()

            # Start bash with environment that signals Meshtastic shell mode
            env = os.environ.copy()
            # Set MESHELL environment variable to signal special mode
            env.update(TERMINAL_ENV_VARS)

            # Start bash without any special prompt arguments
            bash_cmd = "/bin/bash"
            self.terminal_process = subprocess.Popen(
                [bash_cmd],
                stdin=self.terminal_slave,
                stdout=self.terminal_slave,
                stderr=self.terminal_slave,
                close_fds=True,
                preexec_fn=os.setsid,
                env=env
            )

            # Close the slave side in the parent process
            os.close(self.terminal_slave)

            print(f"Created terminal with PID: {self.terminal_process.pid}")
            return True
        except Exception as e:
            print(f"Failed to create terminal: {e}")
            return False

    def connect(self):
        """Connect to the Meshtastic node."""
        try:
            print(f"Connecting to Meshtastic on {self.port}...")
            self.interface = SerialInterface(
                devPath=self.port,
                noProto=False
            )
            print("Connected successfully!")
            try:
                if self.interface.myInfo is not None:
                    self.my_node_num = self.interface.myInfo.my_node_num
            except Exception:
                self.my_node_num = None
            if self.my_node_num is not None:
                print(f"Local node number: !{self.my_node_num:08x}")
            return True
        except Exception as e:
            print(f"Failed to connect to Meshtastic: {e}")
            # A half-open interface would let the service 'run' while deaf and
            # make stop() call close() on a broken object. Drop it.
            self.interface = None
            return False

    def read_terminal_output(self):
        """Read output from terminal asynchronously.

        Runs a respawn loop: when the bash child exits (EOF/EIO on the master
        fd, usually because the user ran 'exit'), the pty is recreated and the
        service keeps working instead of going permanently deaf.
        """
        while self.running:
            if self.terminal_master is None:
                break
            alive = self._read_terminal_once()
            if alive or not self.running:
                break
            # Shell died: close the dead master fd and respawn bash.
            print("Terminal session ended; respawning shell...")
            try:
                os.close(self.terminal_master)
            except OSError:
                pass
            self.terminal_master = None
            self.terminal_process = None
            with self.buffer_lock:
                self.message_buffer = ""
            if not self.create_terminal():
                break

    def _read_terminal_once(self):
        """Inner read loop for one pty generation. Returns True if the loop
        ended because we're shutting down, False if the terminal died."""
        while self.running and self.terminal_master is not None:
            try:
                # Check if there's data available
                ready, _, _ = select.select([self.terminal_master], [], [], 0.1)
                if ready:
                    data = os.read(self.terminal_master, 1024)
                    if data:
                        decoded_data = data.decode('utf-8', errors='ignore')

                        # Filter out unwanted messages (shell startup, agent messages, etc)
                        filtered_data = self.filter_output(decoded_data)

                        if filtered_data:
                            with self.buffer_lock:
                                self.message_buffer += filtered_data
                                self.last_output_time = time.time()

                            # Process the buffer to send messages when needed
                            self.process_buffer()
                else:
                    # Timeout check for buffered data. process_buffer()
                    # acquires buffer_lock itself and re-checks emptiness +
                    # TERMINAL_TIMEOUT, so no unprotected read here.
                    self.process_buffer()

            except OSError as e:
                if e.errno != errno.EIO:
                    print(f"Error reading terminal: {e}")
                return False
            except Exception as e:
                print(f"Unexpected error in terminal reading: {e}")
                return False
        return self.running

    def filter_output(self, output):
        # Check if output matches last command (should be filtered out)
        if self.last_command and output.strip() == self.last_command.strip():
            return ""

        # Remove trailing whitespace but KEEP newlines
        output = output.rstrip(' \t')

        # If it's now empty or just whitespace, return empty string
        if not output.strip():
            return ""

        return output

    def process_buffer(self):
        """Process the buffer and send data when appropriate."""
        with self.buffer_lock:
            if not self.message_buffer:
                return

            # Check if we have a full message (200 bytes or more, or CR/LF)
            message_to_send = ""
            remaining_buffer = ""

            # Split by lines to check for line endings
            lines = self.message_buffer.split('\n')

            if len(self.message_buffer) >= MAX_MESSAGE_LENGTH:
                # Send up to 200 bytes
                message_to_send = self.message_buffer[:MAX_MESSAGE_LENGTH]
                remaining_buffer = self.message_buffer[MAX_MESSAGE_LENGTH:]
            elif len(lines) > 1:
                # We have complete lines, send them
                last_line = lines[-1]
                if last_line == "":
                    # Complete lines with line endings
                    message_to_send = self.message_buffer
                    remaining_buffer = ""
                else:
                    # Partial line, keep in buffer
                    message_to_send = '\n'.join(lines[:-1]) + '\n'
                    remaining_buffer = last_line
            else:
                # Check for timeout
                if (time.time() - self.last_output_time) > TERMINAL_TIMEOUT:
                    # Send whatever we have
                    message_to_send = self.message_buffer
                    remaining_buffer = ""
                else:
                    # Keep for now
                    return

            if message_to_send:
                # Clean up message for sending - BUT KEEP newlines
                message_to_send = message_to_send.rstrip('\r')  # Only remove \r, keep \n

                # Chunk by BYTES (Meshtastic limits the UTF-8 payload, not chars).
                msg_bytes = message_to_send.encode('utf-8')
                chunks = []
                while msg_bytes:
                    cut = min(MAX_MESSAGE_LENGTH, len(msg_bytes))
                    if cut < len(msg_bytes):
                        # Don't split a multi-byte UTF-8 character in half.
                        while cut > 0 and (msg_bytes[cut] & 0xC0) == 0x80:
                            cut -= 1
                    chunks.append(msg_bytes[:cut].decode('utf-8', errors='ignore'))
                    msg_bytes = msg_bytes[cut:]

                # Queue overflow is only possible while the interface is down;
                # drop the tail instead of blocking inside buffer_lock.
                dropped = max(0, len(chunks) - MESSAGE_QUEUE_MAXSIZE)
                if dropped:
                    print(f"WARNING: message queue full, dropping {dropped} chunk(s)")
                    chunks = chunks[:MESSAGE_QUEUE_MAXSIZE]

                # put() would block while we hold buffer_lock (drain rate is
                # 1 msg / SEND_DELAY_SECONDS), stalling read_terminal_output.
                sent = 0
                for chunk in chunks:
                    try:
                        self.message_queue.put_nowait((chunk, self.authorized_node_decimal))
                    except queue.Full:
                        print(f"WARNING: message queue full, dropping remaining {len(chunks) - sent} chunk(s)")
                        break
                    print(f"Sending terminal output: {repr(chunk)}")
                    sent += 1

            self.message_buffer = remaining_buffer

    def handle_terminal_input(self):
        """Handle input from terminal input queue."""
        while self.running:
            try:
                # Check if there's data to write to terminal
                try:
                    data = self.terminal_input_queue.get_nowait()
                except queue.Empty:
                    data = None

                if data:
                    master = self.terminal_master
                    if master is not None:
                        try:
                            # Store the last command for filtering (echo suppression)
                            self.last_command = data.strip()
                            os.write(master, data.encode('utf-8'))
                        except OSError as e:
                            # Pty died (shell exited): drop the command; the
                            # reader thread respawns a fresh shell.
                            print(f"Terminal write failed (session ended?): {e}")
                time.sleep(0.01)  # Small delay to prevent busy waiting
            except Exception as e:
                print(f"Error handling terminal input: {e}")
                break

    @staticmethod
    def normalize_public_key(raw):
        """Normalize a public key from any source to 32 raw bytes, else None.
        Accepts raw bytes, hex string, or base64 (the JSON-dict encoding)."""
        if raw is None:
            return None
        if isinstance(raw, (bytes, bytearray)):
            b = bytes(raw)
            return b if len(b) == 32 else None
        if isinstance(raw, str):
            s = re.sub(r"[\s:]", "", raw.strip())
            if s.startswith("0x"):
                s = s[2:]
            try:
                b = bytes.fromhex(s)
                if len(b) == 32:
                    return b
            except ValueError:
                pass
            try:
                b = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
                if len(b) == 32:
                    return b
            except Exception:
                pass
        return None

    def authenticate_sender(self, packet, sender_num):
        """Verify the sender's identity from a PKI direct message only.

        Only DMs (unicast 'to', pki_encrypted, sender key in the packet) are
        accepted; channel/broadcast messages are ignored entirely. Fail closed:
        every missing or mismatched field rejects the message. Returns None on
        success, or the human-readable reason for rejection."""
        # Must be addressed directly to us (not broadcast). 'to' is compared
        # against the local radio's own nodenum, not the remote --node.
        if packet.get('to') != self.my_node_num:
            return f"not a DM to us (to={self.fmt_node(packet.get('to'))})"

        # Firmware flags PKI-encrypted DMs.
        pki = packet.get('pkiEncrypted') or packet.get('pki_encrypted')
        if not pki:
            return "not PKI-encrypted (public/channel PSK message)"

        # The sender's public key is carried in the packet as 'publicKey'
        # (camelCase: the library converts MeshPacket via protobuf
        # MessageToDict, which emits camelCase field names). Mandatory.
        raw_key = packet.get('publicKey')
        sender_key = self.normalize_public_key(raw_key)
        if sender_key is None:
            return "PKI DM without a valid 32-byte public key in packet"

        # Both CLI bindings must match, independently: the sender's nodenum
        # must be the whitelisted --node AND the carried key must be --key.
        # No CRC32(nodenum == key) assumption: a node can regenerate its key
        # pair, so nodenum and key are bound only by what the operator passed
        # on the CLI. The firmware decrypts PKI DMs with the sender's public
        # key and populates 'publicKey' from that verified key, so requiring
        # both bindings ties the exact node ID to the exact public key.
        if sender_num != self.authorized_node_decimal:
            return (f"unauthorized node {self.fmt_node(sender_num)} "
                    f"(whitelisted node is {self.fmt_node(self.authorized_node_decimal)})")

        if sender_key != self.public_key:
            return (f"public key mismatch (sender key "
                    f"{self.fingerprint(raw_key)}, expected {self.fingerprint(self.public_key)})")

        return None

    @staticmethod
    def fingerprint(raw):
        """Short stable fingerprint of a public key for logs (raw/hex/base64)."""
        key = MeshellService.normalize_public_key(raw)
        if key is None:
            return "none"
        return key.hex()[:12]

    @staticmethod
    def fmt_node(val):
        """Format a node number for logs; tolerate non-int 'to'/'from' values."""
        if isinstance(val, int):
            return f"!{val:08x} ({val})"
        return repr(val)

    def on_message_received(self, packet, interface=None):
        """Handle incoming messages from Meshtastic (PKI DMs only).

        Every ignored text message is logged to stdout with the reason.
        Accepts the extra 'interface' kwarg that meshtastic publishes with
        each packet (pubsub rejects unknown kwargs otherwise)."""
        try:
            # Lazy fallback: if myInfo wasn't populated at connect() time, the
            # 'to' check would silently drop every DM until a daemon restart.
            if self.my_node_num is None and self.interface and self.interface.myInfo:
                self.my_node_num = self.interface.myInfo.my_node_num

            # Only direct messages addressed to the local radio are considered.
            if packet.get('to') != self.my_node_num:
                # Log broadcasts/channel text messages so public traffic is visible.
                decoded = packet.get('decoded') or {}
                port = decoded.get('portnum') or decoded.get('port')
                if port == 'TEXT_MESSAGE_APP':
                    text = decoded.get('text') or ""
                    print(f"IGNORED: text from {self.fmt_node(packet.get('from'))} "
                          f"to {self.fmt_node(packet.get('to'))}: not addressed to us "
                          f"(public channel/broadcast): {repr(text)}")
                return

            # Only TEXT_MESSAGE_APP packets are considered.
            decoded = packet.get('decoded') or {}
            # Some versions use 'portnum', others use 'port'
            port = decoded.get('portnum') or decoded.get('port')
            if port != 'TEXT_MESSAGE_APP':
                return

            # Get the message content
            message = None
            if 'text' in decoded:
                message = decoded['text']
            elif 'payload' in decoded:
                # Try to decode payload if text not present
                payload = decoded['payload']
                if isinstance(payload, (bytes, bytearray)):
                    message = payload.decode('utf-8', errors='ignore')
                else:
                    message = str(payload)

            if not message:
                return

            # 'from' is normally an int nodenum; tolerate string forms.
            sender_num = self.parse_node_id(packet.get('from', ''))
            if sender_num is None:
                print(f"IGNORED: text with unparseable sender "
                      f"{self.fmt_node(packet.get('from'))}: {repr(message)}")
                return

            # Identity check is fail-closed: the sender's key must be
            # verifiable from the PKI DM packet and match --key.
            auth_reason = self.authenticate_sender(packet, sender_num)
            if auth_reason is not None:
                print(f"IGNORED: text from {self.fmt_node(sender_num)} "
                      f"(unauthenticated): reason: {auth_reason}: {repr(message)}")
                return

            print(f"IN: Command from node {self.fmt_node(sender_num)}: {message}")

            # Add CR if not present and send to terminal
            if not message.endswith('\n'):
                message += '\n'
            self.terminal_input_queue.put(message)
        except Exception as e:
            print(f"Error processing message: {e}")
            # Don't let message processing errors crash the service

    def on_connection_lost(self, interface=None):
        """Called when the meshtastic library reports the serial link is gone.

        By design there is NO auto-reconnect: a lost serial connection is a
        fatal error. The main loop sees connection_lost and exits non-zero so
        a supervisor (systemd Restart=, docker, etc.) can restart the service
        with a fresh connect()."""
        print("ERROR: Meshtastic connection lost (serial link down). "
              "Shutting down with error.", flush=True)
        self.connection_lost = True
        self.running = False

    def start(self):
        """Start the service."""
        # SIGTERM (systemd stop / plain `kill`) must shut down cleanly like
        # Ctrl-C: terminate bash, close the pty master fd, close the interface.
        def _sig_handler(signum, frame):
            print(f"Received signal {signum}, stopping...")
            self.running = False

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _sig_handler)
            except (ValueError, OSError):
                pass  # Not the main thread / platform without the signal

        if not self.connect():
            print("Failed to connect to Meshtastic device")
            return 1

        if not self.create_terminal():
            print("Failed to create terminal")
            return 1

        # Register the callback for incoming messages
        pub.subscribe(self.on_message_received, "meshtastic.receive")
        # meshtastic publishes this when its reader thread dies (USB radio
        # unplugged, SerialException, ...). Fatal: stop with an error code.
        pub.subscribe(self.on_connection_lost, "meshtastic.connection.lost")
        print("Service started. Waiting for messages...")

        self.running = True

        # Start terminal reading thread
        self.terminal_thread = threading.Thread(target=self.read_terminal_output)
        self.terminal_thread.start()

        # Start message sender thread
        self.message_sender_thread = threading.Thread(target=self.message_sender_loop)
        self.message_sender_thread.start()

        # Start terminal input handler thread
        self.input_thread = threading.Thread(target=self.handle_terminal_input)
        self.input_thread.start()

        try:
            # Keep the service running
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            print("Stopping service...")
        finally:
            # Runs on ANY exit path, including a raised exception in start().
            self.stop()

        # Exit code contract: 0 = clean stop (Ctrl-C/SIGTERM), 1 = serial link lost.
        return 1 if self.connection_lost else 0

    def message_sender_loop(self):
        """Loop to send messages from the queue with proper delays."""
        while self.running or not self.message_queue.empty():
            try:
                # Wait for a message in the queue
                message_data = self.message_queue.get(timeout=1.0)
                
                # message_data is a tuple of (message, destination_id)
                message, destination_id = message_data
                
                # Send the message with delay
                self.send_text_message_with_delay(message, destination_id)
                
                # Mark task as done
                try:
                    self.message_queue.task_done()
                except ValueError:
                    # Queue was cleared during shutdown
                    pass
                
            except queue.Empty:
                # No messages in queue, continue loop
                continue
            except Exception as e:
                print(f"Error in message sender loop: {e}")
                time.sleep(0.1)  # Small delay to prevent busy looping

    def send_text_message_with_delay(self, message, destination_id=None):
        """Send a text message with a delay between sends."""
        try:
            # If no destination specified, use the configured node ID
            if destination_id is None:
                destination_id = self.node_id

            # Make sure message is not too long (200 BYTES max; process_buffer
            # already chunks, this is a safety net for direct callers).
            msg_bytes = message.encode('utf-8')[:MAX_MESSAGE_LENGTH]
            message = msg_bytes.decode('utf-8', errors='ignore')

            # Send the message via Meshtastic
            if self.interface:
                print(f"OUT: Sending to node !{destination_id:08x} ({destination_id}): {repr(message)}")
                self.interface.sendText(message, destinationId=destination_id)
            else:
                print("ERROR: Interface not connected, cannot send message")
                
            # Timeout before sending next message
            time.sleep(SEND_DELAY_SECONDS)
            
        except Exception as e:
            print(f"Failed to send message: {e}")

    def stop(self):
        """Stop the service."""
        # Notify all threads that they should stop looping
        self.running = False

        # Clear queues
        print("Clearing queues...")
        try:
            with self.terminal_input_queue.mutex:
                self.terminal_input_queue.queue.clear()
            with self.message_queue.mutex:
                self.message_queue.queue.clear()
        except Exception:
            pass  # Ignore errors if queue processing fails

        # Wait for all threads to finish gracefully
        threads_to_join = [
            self.terminal_thread,
            self.message_sender_thread,
            self.input_thread
        ]

        print("Joining threads...")
        for thread in threads_to_join:
            if thread and thread.is_alive():
                thread.join(timeout=5)  # Wait up to 5 seconds for each thread

        # Cleanup terminal
        print("Shutting down virtual terminal...")
        if self.terminal_process:
            try:
                # The shell was started with os.setsid(); signal the whole
                # process group so child processes of commands die too, not
                # just bash itself.
                os.killpg(os.getpgid(self.terminal_process.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    self.terminal_process.terminate()
                except Exception:
                    pass
            try:
                self.terminal_process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self.terminal_process.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    self.terminal_process.kill()
                try:
                    self.terminal_process.wait(timeout=2)
                except Exception:
                    pass
            except Exception as e:
                print(f"Error terminating terminal process: {e}")

        # Close terminal file descriptors
        if self.terminal_master:
            try:
                os.close(self.terminal_master)
            except Exception as e:
                print(f"Error closing terminal master: {e}")

        # Unsubscribe from meshtastic events so no callbacks fire after teardown
        for topic, cb in (("meshtastic.receive", self.on_message_received),
                          ("meshtastic.connection.lost", self.on_connection_lost)):
            try:
                pub.unsubscribe(cb, topic)
            except Exception:
                pass  # was never subscribed (connect failed early)

        print("Closing Meshtastic interface...")
        if self.interface:
            try:
                self.interface.close()
            except Exception as e:
                print(f"Error closing interface: {e}")
        print("Service stopped")


def main():
    parser = argparse.ArgumentParser(description='Meshell - Meshtastic Terminal Router')
    parser.add_argument('--port', required=True, help='Serial port for Meshtastic (e.g., /dev/ACM0)')
    parser.add_argument('--node', required=True, help='Remote node ID')
    parser.add_argument('--key', required=True, help='Remote node public key')

    args = parser.parse_args()

    # Fail fast: a missing/unparseable public key must not run as an open shell.
    parsed_key = MeshellService.parse_public_key(args.key)
    if parsed_key is None:
        print("ERROR: --key is required and must be a valid 32-byte public key (hex or base64)")
        sys.exit(1)

    parsed_node = MeshellService.parse_node_id(args.node)
    if parsed_node is None:
        print("ERROR: --node is not a valid node ID")
        sys.exit(1)

    # Create and start the service
    service = MeshellService(args.port, args.node, args.key)
    sys.exit(service.start())


if __name__ == '__main__':
    main()
