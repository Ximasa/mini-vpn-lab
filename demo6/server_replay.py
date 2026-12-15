import socket
import argparse

from cryptography.exceptions import InvalidTag

from replay_utils import (
    MODES,
    recv_frame,
    send_frame,
    decode_packet
)

HOST = "127.0.0.1"
PORT = 5005

parser = argparse.ArgumentParser()
parser.add_argument("mode", choices=MODES)
args = parser.parse_args()


with socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
) as server:

    server.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server.bind((HOST, PORT))
    server.listen()

    print(f"=== {args.mode.upper()} SERVER ===")
    print(f"Listening on {HOST}:{PORT}", flush=True)

    while True:

        conn, addr = server.accept()

        with conn:

            conn.settimeout(10)

            last_seq = 0
            processed = 0

            print("\nNew session:", addr)

            try:

                while True:

                    packet = recv_frame(conn)

                    if packet is None:
                        break

                    print("\nReceived HEX:", packet.hex())

                    # Kiem tra tinh toan ven
                    try:

                        seq, message = decode_packet(
                            args.mode,
                            packet
                        )

                    except InvalidTag:

                        print(
                            "[REJECTED] Invalid authentication tag"
                        )

                        send_frame(
                            conn,
                            b"REJECTED: INVALID TAG"
                        )

                        continue

                    if args.mode != "unsecured":

                        print(
                            "[OK] AES-GCM integrity verified"
                        )

                    print("Sequence:", seq)

                    # Kiem tra chong phat lai
                    if args.mode == "secured" and seq <= last_seq:

                        print("[REJECTED] Replay detected")

                        send_frame(
                            conn,
                            b"REJECTED: REPLAY"
                        )

                        continue

                    # Cap nhat so thu tu
                    if args.mode == "secured":

                        last_seq = seq

                    # Xu ly thong diep hop le
                    processed += 1

                    print("[ACCEPTED] Message:", message)

                    print("Processed messages:", processed)

                    send_frame(conn, b"ACCEPTED")

            except (OSError, ValueError) as e:

                print("[ERROR]", e)

            print(
                "Session ended. Total processed:",
                processed,
                flush=True
            )
