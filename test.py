#!/usr/bin/env python3
"""Offline unit tests for Meshell (PKI DM auth, node ID parsing; no radio needed).

Also asserts that every ignored message is logged to stdout with a reason."""
import base64
import io
import queue
import re
import time
import unittest
from contextlib import redirect_stdout

from pubsub import pub

from meshell import MeshellService

KEY = bytes(range(1, 33))                      # fake 32-byte X25519 key
NODE_DEC = 0xDEADBEEF                          # whitelisted node (--node)
EVIL_KEY = bytes(32)                           # attacker's key (regenerated-pair case allowed)


def make_service():
    s = MeshellService.__new__(MeshellService)  # no device needed
    s.node_id = NODE_DEC          # remote authorized node (--node)
    s.my_node_num = 0x3F112FD9    # local radio's own nodenum
    s.public_key = KEY
    s.authorized_node_decimal = NODE_DEC
    s.terminal_input_queue = queue.Queue()
    s.interface = None
    return s


def pkt(sender_num=NODE_DEC, to=0x3F112FD9, pki=True, key_b64=None, key=False,
        text="ls", portnum="TEXT_MESSAGE_APP"):
    """Packet dict exactly as meshtastic 2.7 delivers it (camelCase keys,
    publicKey base64). key=False means 'no key field'; key=None injects the
    default KEY; pass a bytes value to inject that key; pass key_b64 for a raw
    base64 key string."""
    p = {"from": sender_num, "to": to,
         "decoded": {"portnum": portnum, "text": text}}
    if pki:
        p["pkiEncrypted"] = True
    if key is None:
        p["publicKey"] = base64.b64encode(KEY).decode()
    elif isinstance(key, (bytes, bytearray)):
        p["publicKey"] = base64.b64encode(bytes(key)).decode()
    elif key_b64 is not None:
        p["publicKey"] = key_b64
    return p


class FakeIface:
    def sendText(self, *a, **k): pass
    def close(self): pass


def make_full_service():
    """Service with fake interface + real pty, ready for start()/stop()."""
    s = make_service()
    s.port = "/dev/null"
    s.running = False
    s.buffer_lock = __import__("threading").Lock()
    s.message_buffer = ""
    s.last_output_time = time.time()
    s.last_command = ""
    s.message_queue = queue.Queue(maxsize=25)
    s.terminal_thread = None
    s.message_sender_thread = None
    s.input_thread = None
    s.terminal_process = None
    s.terminal_master = None
    s.connection_lost = False
    s.interface = FakeIface()
    s.connect = lambda: True
    return s


class TestConnectionLoss(unittest.TestCase):
    """Serial link loss is fatal: no auto-reconnect, service must exit non-zero."""

    def setUp(self):
        self.s = make_service()
        self.s.connection_lost = False
        self.s.running = True

    def test_connection_lost_sets_flags(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.s.on_connection_lost(interface=None)
        self.assertTrue(self.s.connection_lost)
        self.assertFalse(self.s.running)  # main loop exits -> stop() runs
        self.assertIn("connection lost", buf.getvalue())

    def test_start_returns_error_code_on_loss(self):
        import threading as _th
        s = make_full_service()
        result = {}

        def run():
            result["rc"] = s.start()

        t = _th.Thread(target=run, daemon=True)
        t.start()
        time.sleep(0.8)
        pub.sendMessage("meshtastic.connection.lost", interface=s.interface)
        t.join(timeout=15)
        self.assertEqual(result.get("rc"), 1)

    def test_start_returns_zero_on_clean_stop(self):
        import threading as _th
        s = make_full_service()
        result = {}

        def run():
            result["rc"] = s.start()

        t = _th.Thread(target=run, daemon=True)
        t.start()
        time.sleep(0.8)
        s.running = False  # like SIGTERM handler
        t.join(timeout=15)
        self.assertEqual(result.get("rc"), 0)
        self.assertFalse(s.connection_lost)

class TestParse(unittest.TestCase):
    def test_node_id_formats(self):
        s = make_service()
        self.assertEqual(s.parse_node_id("!%08x" % NODE_DEC), NODE_DEC)
        self.assertEqual(s.parse_node_id("%08x" % NODE_DEC), NODE_DEC)
        self.assertEqual(s.parse_node_id(str(NODE_DEC)), NODE_DEC)
        self.assertIsNone(s.parse_node_id("zz"))
        # '!'-prefixed values made only of digits are HEX nodenums, not decimal
        # (e.g. node !00123456): misparsing them as decimal silently rejects
        # every DM from that node.
        self.assertEqual(s.parse_node_id("!00123456"), 0x00123456)
        self.assertEqual(s.parse_node_id("0x12345678"), 0x12345678)
        # Bare all-digits stays decimal.
        self.assertEqual(s.parse_node_id("305419896"), 305419896)
        # Out of uint32 range can never match a real nodenum.
        self.assertIsNone(s.parse_node_id("!1234567890abcdef"))
        self.assertIsNone(s.parse_node_id(""))

    def test_sender_with_digit_only_hex_node(self):
        # End-to-end: whitelisted node !00123456 (hex nodenum of decimal
        # 1193046) must authenticate when meshtastic delivers 'from' as int.
        s = make_service()
        s.node_id = 0x00123456
        s.authorized_node_decimal = 0x00123456
        executed = []
        put = s.terminal_input_queue.put

        def spy(data):
            executed.append(data)
            put(data)

        s.terminal_input_queue.put = spy
        buf = io.StringIO()
        p = pkt(sender_num=0x00123456, key=None)
        with redirect_stdout(buf):
            s.on_message_received(p)
        self.assertEqual(executed, ["ls\n"])
        self.assertNotIn("IGNORED", buf.getvalue())

    def test_key_formats(self):
        s = make_service()
        self.assertEqual(s.parse_public_key(KEY.hex()), KEY)
        self.assertEqual(s.parse_public_key("0x" + KEY.hex()), KEY)
        self.assertEqual(s.parse_public_key(base64.b64encode(KEY).decode()), KEY)
        self.assertIsNone(s.parse_public_key("tooshort"))
        self.assertIsNone(s.parse_public_key(""))


class TestAuth(unittest.TestCase):
    def setUp(self):
        self.executed = []
        self.s = make_service()
        put = self.s.terminal_input_queue.put

        def spy(data):
            self.executed.append(data)
            put(data)

        self.s.terminal_input_queue.put = spy

    def feed(self, packet):
        """Run on_message_received and return (executed_so_far, stdout_log)."""
        buf = io.StringIO()
        before = len(self.executed)
        with redirect_stdout(buf):
            self.s.on_message_received(packet)
        return self.executed[before:], buf.getvalue()

    def assert_ignored(self, packet, reason_pattern):
        """Message must be ignored AND logged to stdout matching reason_pattern."""
        executed, log = self.feed(packet)
        self.assertEqual(executed, [])
        self.assertIn("IGNORED", log)
        self.assertRegex(log, re.compile(reason_pattern))

    def test_valid_pki_dm_accepted(self):
        executed, log = self.feed(pkt(key=None))  # default KEY injected
        self.assertEqual(executed, ["ls\n"])
        self.assertNotIn("IGNORED", log)

    def test_channel_message_ignored(self):
        # No pkiEncrypted flag -> channel PSK message -> ignored with reason.
        self.assert_ignored(pkt(key=None, pki=False),
                            r"not PKI-encrypted \(public/channel PSK message\)")

    def test_broadcast_ignored(self):
        self.assert_ignored(pkt(to=0xFFFFFFFF, key=None),
                            r"to !ffffffff.*public channel/broadcast")

    def test_dm_to_other_node_ignored(self):
        self.assert_ignored(pkt(to=0x11111111, key=None),
                            r"to !11111111.*not addressed to us")

    def test_pki_flag_but_no_key_rejected(self):
        self.assert_ignored(pkt(key=False),
                            r"without a valid 32-byte public key")

    def test_mismatched_key_rejected(self):
        # Right nodenum, different key in the packet (e.g. attacker's key).
        self.assert_ignored(pkt(key=EVIL_KEY), r"public key mismatch")

    def test_spoofed_nodenum_rejected(self):
        # Right key, wrong node number: fails the --node binding.
        self.assert_ignored(pkt(sender_num=0xCAFEBABE, key=None),
                            r"unauthorized node.*whitelisted node is")

    def test_wrong_sender_no_key_match_rejected(self):
        # Attacker DMs us spoofing the whitelisted nodenum but carrying their
        # own key: fails the --key binding.
        self.assert_ignored(pkt(key_b64=base64.b64encode(EVIL_KEY).decode()),
                            r"public key mismatch")

    def test_foreign_valid_key_rejected(self):
        # Attacker's DM to us with their own nodenum + their own key: fails
        # both bindings; the node check comes first.
        self.assert_ignored(pkt(sender_num=0x12345678,
                                key_b64=base64.b64encode(EVIL_KEY).decode()),
                            r"unauthorized node")

    def test_regenerated_key_pair_accepted(self):
        # A node may regenerate its keypair: nodenum need NOT be CRC32(key).
        # If the operator whitelists that exact (node, key) pair, it passes.
        new_key = bytes(range(100, 132))
        self.s.public_key = new_key
        executed, log = self.feed(pkt(key=new_key))
        self.assertEqual(executed, ["ls\n"])
        self.assertNotIn("IGNORED", log)

    def test_snake_case_key_field_rejected(self):
        # Only camelCase 'publicKey' is accepted (the real field the library
        # delivers); snake_case lookalike counts as a missing key.
        p = pkt(key=False)
        p["public_key"] = base64.b64encode(KEY).decode()
        self.assert_ignored(p, r"without a valid 32-byte public key")

    def test_non_text_portnum_ignored(self):
        # Non-text ports are not commands; no log required.
        executed, _ = self.feed(pkt(portnum="POSITION_APP", key=None))
        self.assertEqual(executed, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
