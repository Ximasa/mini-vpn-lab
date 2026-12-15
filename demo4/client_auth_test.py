import runpy
from pathlib import Path
import key_exchange

print("=== AUTHENTICATION TEST ===")
print("1. Correct PSK")
print("2. Wrong PSK")
print("3. Invalid Client Authentication")

choice = input("Chon che do kiem thu: ")

if choice == "1":
    print("[TEST] Su dung PSK chinh xac")

elif choice == "2":
    key_exchange.PSK = Path(
        __file__
    ).with_name("wrong_psk.key").read_bytes()

    print("[TEST] Su dung PSK sai")

elif choice == "3":
    original_create_auth = key_exchange.create_auth

    def invalid_auth(role, transcript):
        tag = original_create_auth(role, transcript)

        if role == b"client":
            return bytes([tag[0] ^ 1]) + tag[1:]

        return tag

    key_exchange.create_auth = invalid_auth

    print("[TEST] Client gui ma xac thuc sai")

else:
    print("Lua chon khong hop le")
    raise SystemExit

runpy.run_module(
    "client_auth",
    run_name="__main__"
)
