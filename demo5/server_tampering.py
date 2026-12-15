import socket
import argparse
from cryptography.exceptions import InvalidTag
from crypto_utils import decrypt_message

HOST = "127.0.0.1"
PORT = 5004

parser = argparse.ArgumentParser()
parser.add_argument(
    "mode",
    choices=["unsecured", "secured"]
)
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

    print(f"=== {args.mode.upper()} SERVER ===", flush=True)
    print(f"Listening on {HOST}:{PORT}")

    while True:
        conn, addr = server.accept()

        with conn:
            conn.settimeout(10)
            print("\nClient connected:", addr)

            try:
                chunks = []

                while True:
                    data = conn.recv(4096)

                    if not data:
                        break

                    chunks.append(data)

                packet = b"".join(chunks)

                print("Received HEX:", packet.hex())

                if args.mode == "secured":
                    message = decrypt_message(packet)
                    print("[OK] Integrity verified")

                else:
                    message = packet.decode("utf-8")
                    print("[INFO] No cryptographic integrity check")

                print("[ACCEPTED] Message:", message)

                conn.sendall(b"ACCEPTED")

            except InvalidTag:
                print(
                    "[REJECTED] Authentication tag verification failed"
                )

                conn.sendall(b"REJECTED")

            except (ValueError, OSError) as e:
                print("[ERROR]", e)
