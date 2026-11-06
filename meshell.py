#!/usr/bin/env python3
"""
Meshell - Meshtastic Terminal Router
A service that creates a virtual terminal and connects it to a Meshtastic node via USB.
"""
import argparse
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
from meshtastic import mesh_pb2, node
import signal
import errno
import re

class MeshellService:
    def __init__(self, port, node_id, public_key):
        self.port = port
        self.node_id = self.parse_node_id(node_id)
        self.public_key = public_key
        self.interface = None
        self.running = False
        self.terminal_pid = None
        self.terminal_master = None
        self.terminal_slave = None
        self.terminal_process = None
        self.terminal_output_queue = queue.Queue()
        self.terminal_input_queue = queue.Queue()
        self.terminal_thread = None
        self.output_buffer = ""
        self.buffer_lock = threading.Lock()
        # Store both decimal and hex representations for comparison
        self.authorized_node_decimal = self.node_id
        self.authorized_node_hex = f"!{self.node_id:08x}"
        self.last_output_time = time.time()
        self.message_buffer = ""
        self.buffer_lock = threading.Lock()
        self.last_command = ""
        self.prompt_pattern = re.compile(r'\x1b\[[0-9;]*m')  # ANSI escape sequences
        self.shell_prompt = None

    def parse_node_id(self, node_id_str):
        """Parse node ID, handling both decimal and hex formats."""
        # Remove any leading ! if present
        if node_id_str.startswith('!'):
            node_id_str = node_id_str[1:]
        
        # If it's already a number, return it
        try:
            return int(node_id_str)
        except ValueError:
            # If it's hex, convert it
            try:
                return int(node_id_str, 16)
            except ValueError:
                return None

    def create_terminal(self):
        """Create a pseudo-terminal for shell session."""
        try:
            # Create a pty pair
            self.terminal_master, self.terminal_slave = pty.openpty()
            
            # Start bash with environment that suppresses prompt and unwanted output
            env = os.environ.copy()
            # Set a very minimal environment to avoid prompt and shell features
            env.update({
                'PS1': '',              # Empty primary prompt
                'PS2': '',              # Empty continuation prompt  
                'PROMPT_COMMAND': '',   # No prompt command
                'HISTFILE': '/dev/null',  # Disable history file
                'HISTSIZE': '0',        # Disable history size
                'TERM': 'dumb',         # Use dumb terminal to avoid escape sequences
                'SHELL': '/bin/bash',
                'BASH_ENV': '/dev/null',  # Prevent loading of .bashrc files
                'ENV': '/dev/null',     # Prevent loading of environment files
                'HOME': os.environ.get('HOME', '/tmp'),  # Set a safe home
                'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'  # Minimal path
            })
            
            # Start bash with clean environment and minimal options
            self.terminal_process = subprocess.Popen(
                ['/bin/bash', '-i', '-c', 'PS1=""; PS2=""; PROMPT_COMMAND=""; HISTFILE="/dev/null"; HISTSIZE="0"; exec bash'],  # Use -c to execute a clean bash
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
            return True
        except Exception as e:
            print(f"Failed to connect to Meshtastic: {e}")
            return False

    def read_terminal_output(self):
        """Read output from terminal asynchronously."""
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
                    # Check if timeout has occurred for buffered data
                    if self.message_buffer and (time.time() - self.last_output_time) > 2:
                        self.process_buffer()
                        
            except OSError as e:
                if e.errno != errno.EIO:
                    print(f"Error reading terminal: {e}")
                break
            except Exception as e:
                print(f"Unexpected error in terminal reading: {e}")
                break

    def filter_output(self, output):
        """Filter out unwanted output like prompts, shell startup messages, etc."""
        # Remove ANSI escape sequences (they're mostly for terminal formatting)
        clean_output = self.prompt_pattern.sub('', output)
        
        # Filter out common unwanted messages
        unwanted_patterns = [
            r'^Agent pid \d+\r\n$',  # Agent pid messages
            r'^Identity added:.*\r\n$',  # SSH identity messages
            r'^\s*\r\n$',  # Empty lines
            r'^\x1b\[[0-9;]*m$',  # Just escape sequences
            r'^\x1b\]0;.*\x07.*\r\n$',  # Title sequences
            r'^\x1b\[[0-9;]*m$',  # Any remaining ANSI sequences
        ]
        
        # Check if output matches last command (should be filtered out)
        if self.last_command and clean_output.strip() == self.last_command.strip():
            return ""
            
        # Filter out the patterns
        for pattern in unwanted_patterns:
            clean_output = re.sub(pattern, '', clean_output, flags=re.MULTILINE)
        
        # Remove trailing whitespace
        clean_output = clean_output.rstrip()
        
        # If it's now empty or just whitespace, return empty string
        if not clean_output.strip():
            return ""
            
        return clean_output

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
            
            if len(self.message_buffer) >= 200:
                # Send up to 200 bytes
                message_to_send = self.message_buffer[:200]
                remaining_buffer = self.message_buffer[200:]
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
                if (time.time() - self.last_output_time) > 2:
                    # Send whatever we have
                    message_to_send = self.message_buffer
                    remaining_buffer = ""
                else:
                    # Keep for now
                    return
                    
            if message_to_send:
                # Clean up message for sending
                message_to_send = message_to_send.rstrip('\r\n')
                if not message_to_send.endswith('\r\n'):
                    message_to_send += '\r\n'
                
                print(f"Sending terminal output: {repr(message_to_send)}")
                # Send to node
                if self.interface:
                    try:
                        self.interface.sendText(message_to_send, destinationId=self.authorized_node_decimal)
                    except Exception as e:
                        print(f"Failed to send message: {e}")
                else:
                    print("ERROR: Interface not connected, cannot send message")
                    
            self.message_buffer = remaining_buffer

    def handle_terminal_input(self):
        """Handle input from terminal input queue."""
        while self.running and self.terminal_master is not None:
            try:
                # Check if there's data to write to terminal
                try:
                    data = self.terminal_input_queue.get_nowait()
                    if data:
                        # Store the last command for filtering
                        if data.strip() and not data.strip().endswith('\n'):
                            self.last_command = data.strip()
                        else:
                            self.last_command = data.strip('\n')
                        
                        os.write(self.terminal_master, data.encode('utf-8'))
                except queue.Empty:
                    pass
                    
                time.sleep(0.01)  # Small delay to prevent busy waiting
            except Exception as e:
                print(f"Error handling terminal input: {e}")
                break

    def on_message_received(self, packet):
        """Handle incoming messages from Meshtastic."""
        # Check if this is a TEXT_MESSAGE_APP packet
        if 'decoded' in packet:
            decoded = packet['decoded']
            # Some versions use 'portnum', others use 'port'
            port = decoded.get('portnum') or decoded.get('port')
            if port == 'TEXT_MESSAGE_APP':
                # Get the message content
                message = None
                if 'text' in decoded:
                    message = decoded['text']
                elif 'payload' in decoded:
                    # Try to decode payload if text not present
                    payload = decoded['payload']
                    if isinstance(payload, bytes):
                        try:
                            message = payload.decode('utf-8')
                        except:
                            message = payload.decode('utf-8', errors='ignore')
                    else:
                        message = str(payload)
                
                if message:
                    sender_node_id = packet.get('from', 'unknown')
                    # Check if the sender is the authorized node (either format)
                    # Convert the sender to decimal for comparison if needed
                    try:
                        sender_as_decimal = int(sender_node_id)
                    except:
                        # If it's in hex format, convert to decimal
                        if sender_node_id.startswith('!'):
                            try:
                                sender_as_decimal = int(sender_node_id[1:], 16)
                            except:
                                sender_as_decimal = None
                        else:
                            sender_as_decimal = None
                    
                    if sender_as_decimal == self.authorized_node_decimal:
                        print(f"IN: Command from node {sender_node_id}: {message}")
                        
                        # Add CR if not present and send to terminal
                        if not message.endswith('\n'):
                            message += '\n'
                        self.terminal_input_queue.put(message)
                    else:
                        print(f"IGNORE: Command from unauthorized node {sender_node_id}: {message}")

    def send_text_message(self, message, destination_id=None):
        """Send a text message back to the specified node."""
        try:
            # If no destination specified, use the configured node ID
            if destination_id is None:
                destination_id = self.node_id
                
            # Make sure message is not too long (200 bytes max)
            if len(message) > 200:
                message = message[:200]
                print("Message truncated to 200 characters")
            
            # Send the message via Meshtastic
            if self.interface:
                print(f"OUT: Sending to node {destination_id}: {repr(message)}")
                self.interface.sendText(message, destinationId=destination_id)
            else:
                print("ERROR: Interface not connected, cannot send message")
        except Exception as e:
            print(f"Failed to send message: {e}")

    def start(self):
        """Start the service."""
        if not self.connect():
            print("Failed to connect to Meshtastic device")
            return
            
        if not self.create_terminal():
            print("Failed to create terminal")
            return
            
        # Register the callback for incoming messages
        pub.subscribe(self.on_message_received, "meshtastic.receive")
        print("Service started. Waiting for messages...")

        self.running = True
        
        # Start terminal reading thread
        self.terminal_thread = threading.Thread(target=self.read_terminal_output, daemon=True)
        self.terminal_thread.start()
        
        # Start terminal input handler thread
        input_thread = threading.Thread(target=self.handle_terminal_input, daemon=True)
        input_thread.start()

        try:
            # Keep the service running
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            print("Stopping service...")
            self.stop()

    def stop(self):
        """Stop the service."""
        self.running = False
        
        # Cleanup terminal
        if self.terminal_process:
            try:
                self.terminal_process.terminate()
                self.terminal_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.terminal_process.kill()
            except Exception as e:
                print(f"Error terminating terminal process: {e}")
        
        # Close terminal file descriptors
        if self.terminal_master:
            try:
                os.close(self.terminal_master)
            except Exception as e:
                print(f"Error closing terminal master: {e}")
        
        if self.interface:
            self.interface.close()
        print("Service stopped")

def main():
    parser = argparse.ArgumentParser(description='Meshell - Meshtastic Terminal Router')
    parser.add_argument('--port', required=True, help='Serial port for Meshtastic (e.g., /dev/ACM0)')
    parser.add_argument('--node', required=True, help='Remote node ID')
    parser.add_argument('--key', required=True, help='Remote node public key')
    
    args = parser.parse_args()
    
    # Create and start the service
    service = MeshellService(args.port, args.node, args.key)
    service.start()

if __name__ == '__main__':
    main()