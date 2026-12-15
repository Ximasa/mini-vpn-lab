import socket

HOST = "127.0.0.1"
PORT = 5000

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()

    print(f"Server đang lắng nghe tại {HOST}:{PORT}")

    while True:
        conn, addr = server.accept()

        with conn:
            print(f"Client kết nối: {addr}")

            chunks = []

            while True:
                data = conn.recv(4096)

                if not data:
                    break

                chunks.append(data)

            message = b"".join(chunks).decode("utf-8")

            print("Dữ liệu nhận được:", message)

            conn.sendall("Đã nhận dữ liệu".encode("utf-8"))
