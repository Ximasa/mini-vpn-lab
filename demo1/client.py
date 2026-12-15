import socket

HOST = "127.0.0.1"
PORT = 5000

message = input("Nhập thông điệp: ")

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.connect((HOST, PORT))

    client.sendall(message.encode("utf-8"))
    client.shutdown(socket.SHUT_WR)

    print("Đã gửi:", message)

    chunks = []

    while True:
        data = client.recv(4096)

        if not data:
            break

        chunks.append(data)

    print("Server phản hồi:", b"".join(chunks).decode("utf-8"))
