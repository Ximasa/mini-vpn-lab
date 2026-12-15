import struct


def show_packet(packet):

    if len(packet) < 36:
        raise ValueError("Invalid secured packet")

    length = struct.pack("!I", len(packet))

    seq = packet[:8]
    nonce = packet[8:20]
    ciphertext = packet[20:-16]
    tag = packet[-16:]

    print("\n--- PACKET STRUCTURE ---")

    print(
        f"Length (4 bytes): {length.hex()} = {len(packet)}"
    )

    print(
        f"Sequence (8 bytes): {seq.hex()} = "
        f"{int.from_bytes(seq, 'big')}"
    )

    print(f"Nonce (12 bytes): {nonce.hex()}")

    print(
        f"Ciphertext ({len(ciphertext)} bytes): "
        f"{ciphertext.hex()}"
    )

    print(f"Tag (16 bytes): {tag.hex()}")

    print("Full frame HEX:", (length + packet).hex())

    print(
        "Total frame size:",
        len(packet) + 4,
        "bytes"
    )
