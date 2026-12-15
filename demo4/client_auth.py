import socket

from cryptography.exceptions import InvalidTag
from key_exchange import (
    generate_keys,
    create_auth,
    verify_auth,
    create_shared_secret,
    derive_session_keys,
    fingerprint,
    encrypt_data,
    decrypt_data,
    send_frame,
    recv_frame
)

HOST = "127.0.0.1"
PORT = 5003

print("=== KEY EXCHANGE CLIENT ===")

message = input("Nhap thong diep: ")

try:
    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as client:

        client.settimeout(30)
        client.connect((HOST, PORT))

        # Bước 1: Tạo cặp khóa Client
        private_key, client_public = generate_keys()

        print("\n[1] Client Public Key:")
        print(client_public.hex())

        send_frame(client, client_public)

        # Bước 2: Nhận Public Key của Server
        server_public = recv_frame(client)

        if len(server_public) != 32:
            raise ValueError("Public Key khong hop le")

        print("\n[2] Server Public Key:")
        print(server_public.hex())

        transcript = client_public + server_public

        # Bước 3: Xác thực Server
        server_auth = recv_frame(client)

        if not verify_auth(
            b"server",
            transcript,
            server_auth
        ):
            raise ValueError(
                "Server authentication failed"
            )

        print("\n[3] Server authentication: SUCCESS")

        # Bước 4: Gửi mã xác thực Client
        client_auth = create_auth(
            b"client",
            transcript
        )

        send_frame(client, client_auth)

        # Bước 5: Tính bí mật chung
        shared_secret = create_shared_secret(
            private_key,
            server_public
        )

        print("[4] Shared secret established")

        # Bước 6: Tạo khóa phiên
        c2s_key, s2c_key = derive_session_keys(
            shared_secret,
            transcript
        )

        print("[5] Session keys established")

        print("C2S key fingerprint:",
              fingerprint(c2s_key))

        print("S2C key fingerprint:",
              fingerprint(s2c_key))

        # Bước 7: Mã hóa thông điệp
        packet = encrypt_data(
            c2s_key,
            message,
            b"client-to-server"
        )

        print("\n[6] Plaintext:", message)
        print("Encrypted packet:")
        print(packet.hex())

        send_frame(client, packet)

        # Bước 8: Nhận phản hồi
        response = recv_frame(client)

        result = decrypt_data(
            s2c_key,
            response,
            b"server-to-client"
        )

        print("\n[7] Server response:", result)

except (ValueError, InvalidTag, OSError) as e:
    print("[REJECTED]", e)
