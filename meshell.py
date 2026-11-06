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
from pubsub import pub
from meshtastic.serial_interface import SerialInterface
from meshtastic import mesh_pb2, node
import threading
import queue

def run_command_in_terminal(command):
    """Execute a command in a virtual terminal and return the output."""
    try:
        # Add newline if not present
        if not command.endswith('\n'):
            command += '\n'
        
        # Run the command and capture output
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=30
        )
        
        output = result.stdout + result.stderr
        
        # Add CR if not present (for proper terminal handling)
        if output and not output.endswith('\r\n'):
            output += '\r\n'
            
        return output
    except subprocess.TimeoutExpired:
        return "Command timed out\n"
    except Exception as e:
        return f"Error executing command: {str(e)}\n"

def parse_node_id(node_id_str):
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

class MeshellService:
    def __init__(self, port, node_id, public_key):
        self.port = port
        self.node_id = parse_node_id(node_id)
        self.public_key = public_key
        self.interface = None
        self.running = False
        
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
    
    def on_message_received(self, packet):
        """Handle incoming messages from Meshtastic."""
        print(f"DEBUG: Received packet: {packet}")
        
        # Check if this is a TEXT_MESSAGE_APP packet
        if 'decoded' in packet:
            decoded = packet['decoded']
            # Some versions use 'portnum', others use 'port'
            port = decoded.get('portnum') or decoded.get('port')
            if port == 'TEXT_MESSAGE_APP':
                print(f"DEBUG: TEXT_MESSAGE_APP packet received from node {packet.get('from', 'unknown')}")
                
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
                    print(f"Received command: {message}")
                    
                    # Execute the command and get output
                    output = run_command_in_terminal(message)
                    print(f"Command output: {repr(output)}")
                    
                    # Send the output back to the original sender node
                    # Use the 'from' field to identify the sender node
                    sender_node_id = packet.get('from')
                    if sender_node_id:
                        self.send_text_message(output, sender_node_id)
                    else:
                        print("ERROR: No sender node ID found in packet")
    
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
                print(f"Attempting to send message to node {destination_id}: {repr(message)}")
                self.interface.sendText(message, destinationId=destination_id)
                print(f"Sent message to node {destination_id}: {message}")
            else:
                print("ERROR: Interface not connected, cannot send message")
        except Exception as e:
            print(f"Failed to send message: {e}")
    
    def start(self):
        """Start the service."""
        if not self.connect():
            print("Failed to connect to Meshtastic device")
            return
        
        # Register the callback for incoming messages
        pub.subscribe(self.on_message_received, "meshtastic.receive")
        print("Service started. Waiting for messages...")
        
        self.running = True
        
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