import os
import hmac
import hashlib
import struct

from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PSK = Path(__file__).with_name("psk.key").read_bytes()

CONTEXT = b"MiniVPN-Lab-v1"
MAX_FRAME = 1024 * 1024


# Nhận đủ n byte từ Socket
def recv_exact(sock, n):
    data = b""

    while len(data) < n:
        chunk = sock.recv(n - len(data))

        if not chunk:
            raise ConnectionError("Ket noi da dong")

        data += chunk

    return data


# Gửi dữ liệu kèm độ dài
def send_frame(sock, data):
    if len(data) > MAX_FRAME:
        raise ValueError("Goi tin qua lon")

    sock.sendall(
        struct.pack("!I", len(data)) + data
    )


# Nhận một gói dữ liệu hoàn chỉnh
def recv_frame(sock):
    header = recv_exact(sock, 4)
    length = struct.unpack("!I", header)[0]

    if length > MAX_FRAME:
        raise ValueError("Goi tin qua lon")

    return recv_exact(sock, length)


# Tạo cặp khóa X25519
def generate_keys():
    private_key = X25519PrivateKey.generate()

    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    return private_key, public_key


# Tạo mã xác thực HMAC
def create_auth(role, transcript):
    return hmac.new(
        PSK,
        CONTEXT + role + transcript,
        hashlib.sha256
    ).digest()


# Kiểm tra mã xác thực
def verify_auth(role, transcript, received_auth):
    expected_auth = create_auth(role, transcript)

    return hmac.compare_digest(
        expected_auth,
        received_auth
    )


# Tính bí mật chung X25519
def create_shared_secret(private_key, peer_public):
    peer_key = X25519PublicKey.from_public_bytes(
        peer_public
    )

    return private_key.exchange(peer_key)


# Tạo hai khóa phiên AES-256 bằng HKDF
def derive_session_keys(shared_secret, transcript):
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=hashlib.sha256(transcript).digest(),
        info=CONTEXT
    ).derive(shared_secret)

    client_to_server = material[:32]
    server_to_client = material[32:]

    return client_to_server, server_to_client


# Hiển thị dấu nhận dạng khóa để so sánh
def fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:16]


# Mã hóa dữ liệu
def encrypt_data(key, message, aad):
    nonce = os.urandom(12)

    ciphertext = AESGCM(key).encrypt(
        nonce,
        message.encode("utf-8"),
        aad
    )

    return nonce + ciphertext


# Giải mã dữ liệu
def decrypt_data(key, packet, aad):
    if len(packet) < 28:
        raise ValueError("Goi tin khong hop le")

    nonce = packet[:12]
    ciphertext = packet[12:]

    plaintext = AESGCM(key).decrypt(
        nonce,
        ciphertext,
        aad
    )

    return plaintext.decode("utf-8")
