#!/usr/bin/env python3
"""Offline unit tests for Meshell authentication (PKI DM only, no radio needed).

Also asserts that every ignored message is logged to stdout with a reason."""
import base64
import io
import queue
import re
import unittest
import zlib
from contextlib import redirect_stdout

from meshell import MeshellService

KEY = bytes(range(1, 33))                      # fake 32-byte X25519 key
NODE_DEC = zlib.crc32(KEY) & 0xFFFFFFFF        # nodenum == CRC32(pubkey)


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


class TestParse(unittest.TestCase):
    def test_node_id_formats(self):
        s = make_service()
        self.assertEqual(s.parse_node_id("!%08x" % NODE_DEC), NODE_DEC)
        self.assertEqual(s.parse_node_id("%08x" % NODE_DEC), NODE_DEC)
        self.assertEqual(s.parse_node_id(str(NODE_DEC)), NODE_DEC)
        self.assertIsNone(s.parse_node_id("zz"))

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
        # bytes(32) with our nodenum: caught by the CRC32(key) binding first.
        self.assert_ignored(pkt(key=bytes(32)), r"key spoofing")

    def test_spoofed_nodenum_rejected(self):
        # Right key, wrong node number (not CRC32 of the key).
        self.assert_ignored(pkt(sender_num=0xCAFEBABE, key=None),
                            r"key spoofing.*CRC32\(key\)")

    def test_wrong_sender_no_key_match_rejected(self):
        # Attacker DMs us spoofing our nodenum but carrying their own key:
        # CRC32(attacker key) != claimed nodenum -> caught by the CRC binding.
        evil = bytes(32)
        self.assert_ignored(pkt(key_b64=base64.b64encode(evil).decode()),
                            r"key spoofing")

    def test_foreign_valid_crc_key_rejected(self):
        # Attacker's DM to us with attacker's nodenum + own valid-CRC key:
        # passes the CRC binding, caught by the configured-key mismatch.
        evil = bytes(32)
        evil_num = zlib.crc32(evil) & 0xFFFFFFFF
        self.assert_ignored(pkt(sender_num=evil_num,
                                key_b64=base64.b64encode(evil).decode()),
                            r"public key mismatch")

    def test_non_text_portnum_ignored(self):
        # Non-text ports are not commands; no log required.
        executed, _ = self.feed(pkt(portnum="POSITION_APP", key=None))
        self.assertEqual(executed, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
