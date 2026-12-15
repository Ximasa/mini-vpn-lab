import os
import struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = Path(__file__).with_name("demo.key").read_bytes()

MODES = ["unsecured", "encryption", "secured"]
MAX_FRAME = 65536


# Nhan du n byte
def recv_exact(sock, n, allow_eof=False):
    data = bytearray()

    while len(data) < n:
        chunk = sock.recv(n - len(data))

        if not chunk:
            if allow_eof and not data:
                return None

            raise ConnectionError("Incomplete frame")

        data.extend(chunk)

    return bytes(data)


# Gui du lieu kem do dai
def send_frame(sock, data):
    if not 0 < len(data) <= MAX_FRAME:
        raise ValueError("Invalid frame length")

    sock.sendall(
        struct.pack("!I", len(data)) + data
    )


# Nhan mot thong diep hoan chinh
def recv_frame(sock):
    header = recv_exact(sock, 4, allow_eof=True)

    if header is None:
        return None

    size = struct.unpack("!I", header)[0]

    if not 0 < size <= MAX_FRAME:
        raise ValueError("Invalid frame length")

    return recv_exact(sock, size)


# Dong goi va ma hoa
def make_packet(mode, seq, message):

    header = struct.pack("!Q", seq)
    data = message.encode("utf-8")

    if mode == "unsecured":
        return header + data

    nonce = os.urandom(12)

    encrypted = AESGCM(KEY).encrypt(
        nonce,
        data,
        header
    )

    return header + nonce + encrypted


# Thao goi va giai ma
def decode_packet(mode, packet):

    if len(packet) < 8:
        raise ValueError("Invalid packet")

    header = packet[:8]
    seq = struct.unpack("!Q", header)[0]

    if mode == "unsecured":

        data = packet[8:]

    else:

        if len(packet) < 36:
            raise ValueError("Invalid encrypted packet")

        nonce = packet[8:20]

        data = AESGCM(KEY).decrypt(
            nonce,
            packet[20:],
            header
        )

    return seq, data.decode("utf-8")
