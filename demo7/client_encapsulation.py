import socket
import argparse

from replay_utils import (
    make_packet,
    send_frame,
    recv_frame
)

from packet_view import show_packet

HOST = "127.0.0.1"
PORT = 5006

parser = argparse.ArgumentParser()

parser.add_argument(
    "--replay",
    action="store_true"
)

args = parser.parse_args()

message = "Message=Hello VPN; Value=100"

print("=== ENCAPSULATION CLIENT ===")

print("\nPlaintext:", message)

print(
    "Plaintext size:",
    len(message.encode("utf-8")),
    "bytes"
)

# Ma hoa va dong goi du lieu
packet = make_packet(
    "secured",
    1,
    message
)

# Hien thi cau truc goi tin
show_packet(packet)

print(
    "Protocol overhead:",
    len(packet) + 4 - len(message.encode("utf-8")),
    "bytes"
)

# Gui du lieu den Server
with socket.create_connection(
    (HOST, PORT),
    timeout=10
) as client:

    send_frame(client, packet)

    response = recv_frame(client)

    print(
        "Server response:",
        response.decode("utf-8")
    )

    # Kiem tra bo sung co che chong phat lai
    if args.replay:

        print(
            "\n[TEST] Resending the exact same packet"
        )

        send_frame(client, packet)

        response = recv_frame(client)

        print(
            "Server response:",
            response.decode("utf-8")
        )
