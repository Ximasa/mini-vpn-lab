import socket
import argparse
import struct

from replay_utils import (
    MODES,
    make_packet,
    send_frame,
    recv_frame
)

HOST = "127.0.0.1"
PORT = 5005

parser = argparse.ArgumentParser()
parser.add_argument("mode", choices=MODES)
args = parser.parse_args()


def transmit(sock, label, packet):

    print("\n" + label)
    print("Packet HEX:", packet.hex())

    send_frame(sock, packet)

    response = recv_frame(sock)

    if response is None:
        raise ConnectionError("Server closed connection")

    print(
        "Server response:",
        response.decode("utf-8")
    )


with socket.create_connection(
    (HOST, PORT),
    timeout=10
) as client:

    print(f"=== {args.mode.upper()} CLIENT ===")

    # Gui goi tin ban dau
    packet1 = make_packet(
        args.mode,
        1,
        "Message=Hello VPN; Value=100"
    )

    transmit(
        client,
        "[1] Original packet - SEQ=1",
        packet1
    )

    # Sao chep va gui lai nguyen ven
    replay = bytes(packet1)

    print(
        "\nReplay identical:",
        replay == packet1
    )

    transmit(
        client,
        "[2] Replay packet - SEQ=1",
        replay
    )

    # Thu sua so thu tu de vuot qua chong phat lai
    if args.mode == "secured":

        modified = (
            struct.pack("!Q", 2)
            + packet1[8:]
        )

        transmit(
            client,
            "[3] Replay with modified SEQ=2",
            modified
        )

    # Gui goi tin moi hop le
    packet2 = make_packet(
        args.mode,
        2,
        "Message=New data; Value=200"
    )

    transmit(
        client,
        "[NEW] New valid packet - SEQ=2",
        packet2
    )
