import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = Path(__file__).with_name("demo.key").read_bytes()

aesgcm = AESGCM(KEY)


def encrypt_message(message):
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(
        nonce,
        message.encode("utf-8"),
        None
    )

    return nonce + ciphertext


def decrypt_message(packet):
    if len(packet) < 28:
        raise ValueError("Gói tin không hợp lệ")

    nonce = packet[:12]
    ciphertext = packet[12:]

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext.decode("utf-8")
