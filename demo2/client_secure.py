import socket
from crypto_utils import encrypt_message

HOST = "127.0.0.1"
PORT = 5001

print("=== SECURED CLIENT ===")

message = input("Nhập thông điệp: ")

packet = encrypt_message(message)

print("\nBản rõ:", message)
print("Nonce:", packet[:12].hex())
print("Bản mã:", packet[12:-16].hex())
print("Authentication Tag:", packet[-16:].hex())

print("\n[OK] Mã hóa thành công")

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.connect((HOST, PORT))

    client.sendall(packet)
    client.shutdown(socket.SHUT_WR)

    print("[OK] Đã gửi gói tin mã hóa")

    chunks = []

    while True:
        data = client.recv(4096)

        if not data:
            break

        chunks.append(data)

    response = b"".join(chunks).decode("utf-8")

    print("Server phản hồi:", response)
