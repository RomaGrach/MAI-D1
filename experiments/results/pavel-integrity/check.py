"""Offline, fixed-key MAI-D1 examples for one-bit AEAD mutation tests only."""
import csv
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# Public synthetic values. Never use this key and nonce for live traffic.
TEST_KEY = bytes(range(32))
TEST_SALT = b"ABCD"
SEQUENCE = (42).to_bytes(8, "big")
IP_PACKET = bytes.fromhex("450000180000000040fd654d0a4d00010a4d000274657374")
KNOWN_RECORD = bytes.fromhex("000000000000002a78677baa93ac0ca05006dbff2436c792dc3699bf8ad0")


def plaintext_for(payload, bucket):
    body = len(payload).to_bytes(2, "big") + payload
    # 256 octets in the first bucket include the 8-octet sequence and 16-octet tag.
    return body.ljust(232, b"\0") if bucket else body


def open_record(aead, frame):
    sequence = frame[:8]
    return aead.decrypt(TEST_SALT + sequence, frame[8:], sequence)


def count_rejections(aead, frame):
    counts = {"sequence": 0, "ciphertext": 0, "tag": 0}
    for offset in range(len(frame)):
        field = "ciphertext"
        if offset < 8:
            field = "sequence"
        elif offset >= len(frame) - 16:
            field = "tag"
        for bit in range(8):
            changed = bytearray(frame)
            changed[offset] ^= 1 << bit
            try:
                open_record(aead, bytes(changed))
            except InvalidTag:
                counts[field] += 1
            else:
                raise RuntimeError(f"Unexpected acceptance of byte {offset}, bit {bit}")
    return counts


def main():
    aead = ChaCha20Poly1305(TEST_KEY)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("fixture", "wire_bytes", "sequence_rejected", "ciphertext_rejected",
                     "tag_rejected", "total_rejected", "unchanged_opens"))
    for label, payload, bucket in (("V", b"test", False), ("R", IP_PACKET, False),
                                    ("B", IP_PACKET, True)):
        body = plaintext_for(payload, bucket)
        frame = SEQUENCE + aead.encrypt(TEST_SALT + SEQUENCE, body, SEQUENCE)
        if label == "V" and frame != KNOWN_RECORD:
            raise RuntimeError("C vector mismatch")
        for attempt in range(2):
            if open_record(aead, frame) != body:
                raise RuntimeError(f"Positive control {attempt + 1} failed")
        counts = count_rejections(aead, frame)
        writer.writerow((label, len(frame), counts["sequence"], counts["ciphertext"],
                         counts["tag"], sum(counts.values()), 2))


if __name__ == "__main__":
    main()
