"""Create missing local lab keys without replacing existing keys."""
import os
import secrets
from pathlib import Path

if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    for number in range(2, 8):
        names = ["psk.key" if number in (3, 4) else "demo.key"]
        if number == 4:
            names.append("wrong_psk.key")
        for name in names:
            path = root / f"demo{number}" / name
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                continue
            with os.fdopen(fd, "wb") as key:
                key.write(secrets.token_bytes(32))
