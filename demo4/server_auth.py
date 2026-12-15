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


def handle_client(conn):

    # Bước 1: Nhận Public Key của Client
    client_public = recv_frame(conn)

    print("\n[1] Nhan Client Public Key:")
    print(client_public.hex())

    if len(client_public) != 32:
        raise ValueError("Public Key khong hop le")

    # Bước 2: Tạo cặp khóa Server
    private_key, server_public = generate_keys()

    print("\n[2] Server Public Key:")
    print(server_public.hex())

    send_frame(conn, server_public)

    # Lưu thông tin trao đổi giữa hai bên
    transcript = client_public + server_public

    # Bước 3: Xác thực Server
    server_auth = create_auth(
        b"server",
        transcript
    )

    send_frame(conn, server_auth)

    # Bước 4: Xác thực Client
    client_auth = recv_frame(conn)

    if not verify_auth(
        b"client",
        transcript,
        client_auth
    ):
        raise ValueError("Client authentication failed")

    print("\n[3] Client authentication: SUCCESS")

    # Bước 5: Tính bí mật chung
    shared_secret = create_shared_secret(
        private_key,
        client_public
    )

    print("[4] Shared secret established")

    # Bước 6: Dẫn xuất khóa phiên
    c2s_key, s2c_key = derive_session_keys(
        shared_secret,
        transcript
    )

    print("[5] Session keys established")

    print("C2S key fingerprint:",
          fingerprint(c2s_key))

    print("S2C key fingerprint:",
          fingerprint(s2c_key))

    # Bước 7: Nhận dữ liệu mã hóa
    packet = recv_frame(conn)

    print("\n[6] Encrypted packet:")
    print(packet.hex())

    message = decrypt_data(
        c2s_key,
        packet,
        b"client-to-server"
    )

    print("\n[7] Integrity verified")
    print("[8] Decrypted message:", message)

    # Gửi phản hồi mã hóa
    response = encrypt_data(
        s2c_key,
        "SUCCESS",
        b"server-to-client"
    )

    send_frame(conn, response)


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

    print("=== KEY EXCHANGE SERVER ===")
    print(f"Listening on {HOST}:{PORT}")

    while True:
        conn, addr = server.accept()

        with conn:
            conn.settimeout(30)

            print("\nClient connected:", addr)

            try:
                handle_client(conn)

            except (ValueError, InvalidTag, OSError) as e:
                print("[REJECTED]", e)
