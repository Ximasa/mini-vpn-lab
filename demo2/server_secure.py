import socket
from crypto_utils import decrypt_message
from cryptography.exceptions import InvalidTag

HOST = "127.0.0.1"
PORT = 5001

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server.bind((HOST, PORT))
    server.listen()

    print("=== SECURED SERVER ===")
    print(f"Đang lắng nghe tại {HOST}:{PORT}")

    while True:
        conn, addr = server.accept()

        with conn:
            print("\nClient kết nối:", addr)

            chunks = []

            while True:
                data = conn.recv(4096)

                if not data:
                    break

                chunks.append(data)

            packet = b"".join(chunks)

            print("Gói tin nhận được (HEX):")
            print(packet.hex())

            try:
                message = decrypt_message(packet)

                print("[OK] Kiểm tra toàn vẹn thành công")
                print("[OK] Giải mã thành công")
                print("Nội dung gốc:", message)

                conn.sendall(b"SUCCESS")

            except (InvalidTag, ValueError):
                print("[ERROR] Gói tin không hợp lệ")
                conn.sendall(b"REJECTED")
