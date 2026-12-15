import socket
import argparse
from crypto_utils import encrypt_message

HOST = "127.0.0.1"
PORT = 5004

MESSAGE = "Message=Hello VPN; Value=100"

parser = argparse.ArgumentParser()

parser.add_argument(
    "mode",
    choices=["unsecured", "secured"]
)

parser.add_argument(
    "test",
    choices=["normal", "tampered"]
)

args = parser.parse_args()

print(f"=== {args.mode.upper()} CLIENT ===")
print("Original message:", MESSAGE)

# Chuẩn bị dữ liệu
if args.mode == "unsecured":
    original = MESSAGE.encode("utf-8")

else:
    original = encrypt_message(MESSAGE)

packet = original

# Mô phỏng sửa đổi dữ liệu
if args.test == "tampered":

    if args.mode == "unsecured":

        packet = original.replace(
            b"Value=100",
            b"Value=900",
            1
        )

    else:

        changed = bytearray(original)
        changed[12] ^= 1
        packet = bytes(changed)

    print("[TEST] Data modified before sending")

else:
    print("[TEST] Original data unchanged")

# Hiển thị dữ liệu trước khi gửi
if args.mode == "unsecured":
    print("Sent message:", packet.decode("utf-8"))

else:
    print("Original packet HEX:", original.hex())
    print("Sent packet HEX:    ", packet.hex())

    print(
        "Authentication tag unchanged:",
        original[-16:] == packet[-16:]
    )

# Gửi dữ liệu đến Server
with socket.create_connection(
    (HOST, PORT),
    timeout=10
) as client:

    client.sendall(packet)
    client.shutdown(socket.SHUT_WR)

    chunks = []

    while True:
        data = client.recv(4096)

        if not data:
            break

        chunks.append(data)

    response = b"".join(chunks).decode("utf-8")

    print("Server response:", response)
