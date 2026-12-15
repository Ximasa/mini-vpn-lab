import socket

from cryptography.exceptions import InvalidTag

from replay_utils import (
    recv_frame,
    send_frame,
    decode_packet
)

from packet_view import show_packet

HOST = "127.0.0.1"
PORT = 5006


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

    print("=== DECAPSULATION SERVER ===")
    print(f"Listening on {HOST}:{PORT}", flush=True)

    while True:

        conn, addr = server.accept()

        with conn:

            conn.settimeout(10)
            last_seq = 0

            print("\nNew connection:", addr)

            try:

                while True:

                    # Nhan goi du lieu
                    packet = recv_frame(conn)

                    if packet is None:
                        break

                    # Hien thi cac thanh phan
                    show_packet(packet)

                    # Kiem tra va giai ma
                    try:

                        seq, message = decode_packet(
                            "secured",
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

                    print(
                        "[OK] AES-GCM integrity verified"
                    )

                    # Kiem tra chong phat lai
                    if seq <= last_seq:

                        print("[REJECTED] Replay detected")

                        send_frame(
                            conn,
                            b"REJECTED: REPLAY"
                        )

                        continue

                    last_seq = seq

                    print("[OK] Sequence accepted:", seq)

                    print(
                        "[OK] Recovered plaintext:",
                        message
                    )

                    send_frame(conn, b"ACCEPTED")

            except (OSError, ValueError) as e:

                print("[ERROR]", e)
