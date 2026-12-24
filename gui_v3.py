#!/usr/bin/env python3
"""Mini VPN Visual Lab — 5 security concepts, 4-step TCP relay and cryptography.
Run: python gui_v3.py   |   Test without GUI: python gui_v3.py --self-test
Educational simulation only. Not a VPN, not a production protocol.
"""
import argparse
import hashlib
import hmac
import os
import queue
import socket
import struct
import threading
import tkinter as tk
from dataclasses import dataclass
from tkinter import ttk, messagebox

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HOST, PORT = '127.0.0.1', 5060
MESSAGE = 'Mật khẩu: demo123'
PAYMENT = 'Số tiền: 100.000đ'
CHANGED = 'Số tiền: 900.000đ'
COMMAND = b'ADD 1'


@dataclass
class Step:
    title: str
    value: str
    detail: str


@dataclass
class Row:
    title: str
    cells: tuple  # exactly four steps, derived from actual transfers
    result: str
    tone: str
    passed: bool


@dataclass(frozen=True)
class WireEvent:
    """Only data visible to the local relay — never an endpoint secret/log."""
    direction: str
    label: str  # educational protocol label, not a secret endpoint value
    action: str
    captured: bytes
    forwarded: bytes


@dataclass
class Scene:
    rows: list
    log: list
    summary: str
    relay_ports: tuple = ()
    captures: tuple = ()


class LocalWire:
    """A listener on localhost. Each session uses a local simulated relay."""
    def __init__(self, port):
        self.port = port
        self.log = []
        self.relay_ports = []
        self.capture_groups = []

    def __enter__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.listener.bind((HOST, self.port))
            self.listener.listen(4)
            self.listener.settimeout(3)
        except Exception:
            self.listener.close()
            raise
        self.note(f'Server TCP localhost {HOST}:{self.listener.getsockname()[1]}. Client → Relay nội bộ → Server.')
        return self

    def __exit__(self, *_):
        self.listener.close()

    def pair(self):
        return Connection(self)

    def note(self, s):
        self.log.append(s)


class Connection:
    """Two real TCP connections; relay can only inspect received frame bytes.

    This is a controlled simulation of an observer on a path, not packet
    sniffing on other people's networks. Endpoints and relay are localhost.
    """
    def __init__(self, wire):
        self.wire = wire
        self.sockets = []
        self.last_captured = None
        self.events = []

    def __enter__(self):
        try:
            relay_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sockets.append(relay_listener)
            relay_listener.bind((HOST, 0))
            relay_listener.listen(1)
            relay_listener.settimeout(3)
            self.wire.relay_ports.append(relay_listener.getsockname()[1])
            self.client = socket.create_connection((HOST, relay_listener.getsockname()[1]), timeout=3)
            self.sockets.append(self.client)
            self.relay_client, _ = relay_listener.accept()
            self.sockets.append(self.relay_client)
            self.relay_server = socket.create_connection((HOST, self.wire.listener.getsockname()[1]), timeout=3)
            self.sockets.append(self.relay_server)
            self.server, _ = self.wire.listener.accept()
            self.sockets.append(self.server)
            for s in self.sockets:
                s.settimeout(3)
            self.wire.capture_groups.append(self.events)
            self.wire.note(f'Phiên TCP: Client → Relay {HOST}:{relay_listener.getsockname()[1]} → Server {HOST}:{self.wire.listener.getsockname()[1]}.')
            return self
        except Exception:
            self.__exit__()
            raise

    def __exit__(self, *_):
        for s in reversed(self.sockets):
            s.close()

    @staticmethod
    def exact(s, n):
        out = bytearray()
        while len(out) < n:
            chunk = s.recv(n - len(out))
            if not chunk:
                raise ConnectionError('Kết nối bị đóng giữa chừng.')
            out.extend(chunk)
        return bytes(out)

    @staticmethod
    def send_frame(sock, data):
        sock.sendall(struct.pack('!I', len(data)) + data)

    def receive_frame(self, sock):
        n = struct.unpack('!I', self.exact(sock, 4))[0]
        if n > 65536:
            raise ValueError('Gói vượt giới hạn demo.')
        return self.exact(sock, n)

    def transfer(self, data, label, reverse=False, alter=None):
        if reverse:
            sender, tap_in, tap_out, receiver = self.server, self.relay_server, self.relay_client, self.client
            source, dest = 'Server', 'Client'
        else:
            sender, tap_in, tap_out, receiver = self.client, self.relay_client, self.relay_server, self.server
            source, dest = 'Client', 'Server'
        self.send_frame(sender, data)
        captured = self.receive_frame(tap_in)
        if captured != data:
            raise ValueError('Dữ liệu đến relay không khớp.')
        if not reverse:
            self.last_captured = captured  # exact bytes observed before change
        self.wire.note(f'{source} → Relay | {label} | BẮT ĐƯỢC {len(captured)} byte | HEX: {captured.hex()}')
        forwarded = alter(captured) if alter else captured
        if alter:
            self.wire.note(f'Relay mô phỏng sửa gói | trước: {captured.hex()} | sau: {forwarded.hex()}')
        self.send_frame(tap_out, forwarded)
        received = self.receive_frame(receiver)
        if received != forwarded:
            raise ValueError('Dữ liệu đến người nhận không khớp.')
        self.wire.note(f'Relay → {dest} | {label} | {len(received)} byte | HEX: {received.hex()}')
        self.events.append(WireEvent(f"{source} → {dest}", label, "modify" if alter else "capture", captured, forwarded))
        return received

    def replay_captured(self, label, alter=None):
        if self.last_captured is None:
            raise ValueError('Relay chưa có gói để gửi lại.')
        original = self.last_captured
        forwarded = alter(original) if alter else original
        self.send_frame(self.relay_server, forwarded)
        got = self.receive_frame(self.server)
        if got != forwarded:
            raise ValueError('Gói phát lại không khớp.')
        self.wire.note(f'Relay → Server (Client KHÔNG gửi lần nữa) | {label} | HEX: {got.hex()} | giống gói đã bắt: {got == original}')
        self.events.append(WireEvent('Relay → Server', label, 'modify_replay' if alter else 'replay', original, got))
        return got


def protect(key, msg, aad=b''):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, msg, aad)


def unprotect(key, payload, aad=b''):
    return AESGCM(key).decrypt(payload[:12], payload[12:], aad)


def snippet(b, count=5):
    return b[:count].hex(' ').upper() + (' …' if len(b) > count else '')


def fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:12].upper()


def proof(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def encryption(wire, message):
    raw = message.encode('utf-8')
    with wire.pair() as c:
        plain = c.transfer(raw, 'Bản rõ')
        captured = c.last_captured.decode('utf-8')
        decoded = plain.decode('utf-8')
    rows = [Row('Không mã hóa', (
        Step('Thông điệp gốc', message, 'Client muốn gửi tin nhắn.'),
        Step('Không biến đổi', message, 'Bản rõ được đặt vào gói TCP.'),
        Step('Sao chép gói đang đi qua', captured, 'Đọc byte theo UTF-8, thấy ngay bản rõ.'),
        Step('Nhận bản rõ', decoded, 'Máy chủ đọc trực tiếp, không giải mã.'),
    ), 'LỘ NỘI DUNG', 'danger', decoded == captured == message)]
    key = AESGCM.generate_key(bit_length=256)
    with wire.pair() as c:
        frame = protect(key, raw)
        received = c.transfer(frame, 'Nonce + bản mã + thẻ xác thực')
        captured = c.last_captured
        recovered = unprotect(key, received).decode('utf-8')
    wire.note(f'Bản rõ được khôi phục: {recovered}; AES-GCM xác thực thẻ thành công.')
    rows.append(Row('Có mã hóa (AES-GCM)', (
        Step('Thông điệp gốc', message, 'Client và Server có cùng khóa bí mật.'),
        Step('AES-GCM + khóa bí mật', 'Giá trị một lần: '+snippet(frame[:12],3)+'\nMã: '+snippet(frame[12:-16],3)+'\nThẻ: '+snippet(frame[-16:],3), 'Mã hóa và đóng gói; giữ khóa bí mật.'),
        Step('Sao chép byte trên đường truyền', 'Giá trị một lần: '+snippet(captured[:12],3)+'\nMã: '+snippet(captured[12:-16],3)+'\nThẻ: '+snippet(captured[-16:],3), 'Thấy các byte đã mã hóa; không có khóa để đọc bản rõ.'),
        Step('Kiểm tra thẻ, giải mã', recovered, 'Dùng khóa đúng để khôi phục bản rõ.'),
    ), 'NỘI DUNG ĐƯỢC BẢO VỆ', 'success', recovered == message and captured == frame and captured != raw))
    return Scene(rows, wire.log, 'Mã hóa biến bản rõ thành bản mã trước khi truyền. Máy chủ có khóa đúng mới giải mã được.')


def authentication(wire):
    shared = os.urandom(32)
    rows = []
    for valid in (False, True):
        client_secret = shared if valid else os.urandom(32)
        with wire.pair() as c:
            cn = c.transfer(os.urandom(32), 'Thử thách Client (nonce)')
            sn = c.transfer(os.urandom(32), 'Thử thách Server (nonce)', reverse=True)
            transcript = b'visual-auth-v1' + cn + sn
            server_mac = c.transfer(proof(shared, b'server|' + transcript), 'Bằng chứng HMAC Server', reverse=True)
            server_ok = hmac.compare_digest(server_mac, proof(client_secret, b'server|' + transcript))
            # In the negative case the simulated impostor submits a proof anyway.
            client_mac = proof(client_secret, b'client|' + transcript)
            received = c.transfer(client_mac, 'Bằng chứng HMAC Client')
            captured = c.last_captured
            expected = proof(shared, b'client|' + transcript)
            client_ok = hmac.compare_digest(received, expected)
            accepted = server_ok and client_ok
            response = c.transfer(b'ACCEPTED' if accepted else b'REJECTED', 'Quyết định xác thực', reverse=True)
        wire.note(f'Client kiểm tra Server: {server_ok}; Server tính HMAC mong đợi={expected.hex()}; khớp={client_ok}; {response.decode()}')
        good = accepted == valid and server_ok == valid and client_ok == valid
        rows.append(Row('Kẻ giả mạo kết nối' if not valid else 'Người dùng hợp lệ', (
            Step('Yêu cầu kết nối', 'Khóa chung đúng' if valid else 'Khóa chung sai', 'PSK cài sẵn, không gửi khóa qua mạng.'),
            Step('Tạo mã chứng minh HMAC', snippet(client_mac), 'Dùng PSK + thử thách mới của hai bên.'),
            Step('Người quan sát bắt được', 'Thử thách: '+snippet(sn,3)+'\nHMAC: '+snippet(captured,3), 'Thấy thử thách và HMAC, không thấy PSK.'),
            Step('Tự tính HMAC để đối chiếu', ('KHỚP' if client_ok else 'KHÔNG KHỚP')+'\n'+snippet(expected), 'Máy chủ xác minh Client; Client cũng xác minh Server.'),
        ), 'CHO PHÉP THIẾT LẬP PHIÊN' if accepted else 'TỪ CHỐI THIẾT LẬP PHIÊN', 'success' if valid and good else 'danger', good and response == (b'ACCEPTED' if valid else b'REJECTED')))
    return Scene(rows, wire.log, 'Xác thực chứng minh hai bên biết khóa chung bằng HMAC; không gửi trực tiếp khóa chung.')


def exchange(wire):
    psk = os.urandom(32)
    rows = []
    fps = []
    for session in (1, 2):
        with wire.pair() as c:
            a = X25519PrivateKey.generate(); b = X25519PrivateKey.generate()
            ap = a.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            bp = b.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ap_received = c.transfer(ap, 'Khóa công khai Client')
            captured_ap = c.last_captured
            bp_received = c.transfer(bp, 'Khóa công khai Server', reverse=True)
            context = b'visual-kx-v1|' + ap_received + bp_received
            sp = c.transfer(proof(psk, b'server|' + context), 'HMAC xác thực Server', reverse=True)
            cp = c.transfer(proof(psk, b'client|' + context), 'HMAC xác thực Client')
            if not (hmac.compare_digest(sp, proof(psk, b'server|' + context)) and hmac.compare_digest(cp, proof(psk, b'client|' + context))):
                raise ValueError('Xác thực trao đổi khóa thất bại.')
            from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
            sa = a.exchange(X25519PublicKey.from_public_bytes(bp_received))
            sb = b.exchange(X25519PublicKey.from_public_bytes(ap_received))
            salt = hashlib.sha256(context).digest()
            ka = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b'visual-session-key').derive(sa)
            kb = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b'visual-session-key').derive(sb)
            received = c.transfer(protect(ka, b'Hello VPN', context), 'Bản mã dùng khóa phiên mới')
            ok = unprotect(kb, received, context) == b'Hello VPN' and hmac.compare_digest(ka, kb)
            fa, fb = fingerprint(ka), fingerprint(kb)
            fps.append(fa)
            wire.note(f'Phiên {session}: Client fingerprint={fa}; Server fingerprint={fb}; giải mã thử={ok}. Không gửi khóa phiên hay khóa riêng.')
        rows.append(Row(f'Phiên kết nối {session}', (
            Step('Client tạo cặp khóa', 'Công khai: '+snippet(ap,4), 'Giữ khóa riêng; gửi khóa công khai.'),
            Step('X25519 + HKDF', 'Mã nhận diện:\n'+fa, 'Khóa riêng Client + khóa công khai Server → khóa phiên.'),
            Step('Bắt gói trao đổi hai chiều', 'Client: '+snippet(captured_ap,3)+'\nServer: '+snippet(bp_received,3), 'Thấy khóa công khai và HMAC; không thấy khóa phiên.'),
            Step('Server cũng tự tạo khóa phiên', 'Mã nhận diện:\n'+fb, 'Giữ khóa riêng, dùng khóa công khai Client; giải mã thử Hello VPN.'),
        ), 'HAI BÊN CÙNG KHÓA' if ok else 'KHÓA KHÔNG KHỚP', 'success' if ok else 'danger', ok))
    different = fps[0] != fps[1]
    rows[1].passed = rows[1].passed and different
    rows[1].result = 'KHÓA MỚI, HAI BÊN GIỐNG NHAU' if rows[1].passed else 'KIỂM TRA KHÓA LỖI'
    rows[1].tone = 'success' if rows[1].passed else 'danger'
    return Scene(rows, wire.log, 'Khóa công khai trao đổi hai chiều; khóa riêng không rời máy. Hai fingerprint (mã nhận diện khóa) giống nhau; phiên mới tạo khóa mới.' if different else 'Không xác nhận được khóa mới.')


def integrity(wire):
    raw = PAYMENT.encode(); changed = CHANGED.encode()
    with wire.pair() as c:
        received = c.transfer(raw, 'Bản rõ', alter=lambda _: changed)
        captured = c.last_captured.decode('utf-8')
        accepted = received.decode()
        c.transfer(b'ACCEPTED', 'Phản hồi Server', reverse=True)
    rows = [Row('Không kiểm tra toàn vẹn', (
        Step('Nội dung ban đầu', PAYMENT, 'Client gửi yêu cầu đúng.'),
        Step('Không tạo thẻ xác thực', PAYMENT, 'Không có giá trị bảo mật để đối chiếu.'),
        Step('Đọc rồi sửa nội dung', f'{captured}\n→ {accepted}', 'Relay thay bản rõ trước khi chuyển tiếp.'),
        Step('Nhận và chấp nhận', accepted, 'Không biết dữ liệu đã bị thay đổi.'),
    ), 'DỮ LIỆU SAI ĐƯỢC CHẤP NHẬN', 'danger', captured == PAYMENT and accepted == CHANGED)]
    key = AESGCM.generate_key(bit_length=256)
    with wire.pair() as c:
        # Positive control: an intact packet passes.
        normal = c.transfer(protect(key, raw), 'Gói nguyên vẹn đối chứng')
        normal_ok = unprotect(key, normal) == raw
        frame = protect(key, raw)
        def flip(payload):
            changed_payload = bytearray(payload); changed_payload[12] ^= 1
            return bytes(changed_payload)
        tampered = c.transfer(frame, 'Bản mã bị sửa 1 bit', alter=flip)
        original = c.last_captured
        try:
            unprotect(key, tampered)
            rejected = False
        except InvalidTag:
            rejected = True
        c.transfer(b'REJECTED: INVALID TAG' if rejected else b'ACCEPTED', 'Phản hồi Server', reverse=True)
        wire.note(f'Gói đối chứng giải mã đúng: {normal_ok}; gói bị sửa InvalidTag: {rejected}; tag không đổi: {original[-16:] == tampered[-16:]}')
    rows.append(Row('Có kiểm tra toàn vẹn (AES-GCM)', (
        Step('Nội dung ban đầu', PAYMENT, 'Client gửi cùng nội dung đúng.'),
        Step('Mã hóa + tạo thẻ xác thực', 'Mã: '+snippet(original[12:-16],3)+'\nTag: '+snippet(original[-16:],3), 'Thẻ giúp xác thực bản mã bằng khóa bí mật.'),
        Step('Bắt và sửa 1 bit bản mã', f'{original[12]:02X} → {tampered[12]:02X}\nTag: '+snippet(tampered[-16:],3), 'Thẻ cũ giữ nguyên; không tạo được thẻ đúng.'),
        Step('Kiểm tra thẻ xác thực', 'THẺ KHÔNG HỢP LỆ' if rejected else 'THẺ HỢP LỆ', 'Server dùng khóa để xác minh; từ chối gói lỗi.' if rejected else 'Không phát hiện sửa đổi.'),
    ), 'GÓI TIN BỊ TỪ CHỐI' if rejected else 'GÓI SAI ĐÃ ĐƯỢC NHẬN', 'success' if rejected and normal_ok else 'danger', rejected and normal_ok and original[-16:] == tampered[-16:]))
    return Scene(rows, wire.log, 'Kiểm tra toàn vẹn: thẻ xác thực không còn khớp khi bản mã bị sửa, nên máy chủ không xử lý dữ liệu sai.')


def replay(wire):
    rows = []
    for secured in (False, True):
        key = AESGCM.generate_key(bit_length=256)
        seq = struct.pack('!Q', 1)
        frame = (seq + protect(key, COMMAND, seq)) if secured else protect(key, COMMAND)
        seen = set(); total = 0; accepted = []; captured = None
        with wire.pair() as c:
            for i in range(2):
                if i == 0:
                    got = c.transfer(frame, 'Gói lần đầu')
                    captured = c.last_captured
                else:
                    got = c.replay_captured('Gửi lại chính xác gói đã bắt')
                if secured:
                    seq_in, ciphertext = got[:8], got[8:]
                    msg = unprotect(key, ciphertext, seq_in)
                    number = struct.unpack('!Q', seq_in)[0]
                    ok = number not in seen and msg == COMMAND
                    if ok:
                        seen.add(number)
                else:
                    ok = unprotect(key, got) == COMMAND
                if ok:
                    total += 1
                accepted.append(ok)
                c.transfer(b'ACCEPTED' if ok else b'REJECTED: REPLAY', 'Quyết định Server', reverse=True)
            if secured:
                got = c.replay_captured('Đối chứng: sửa số thứ tự', alter=lambda b: struct.pack('!Q', 2)+b[8:])
                try:
                    unprotect(key, got[8:], got[:8]); tag_fail = False
                except InvalidTag:
                    tag_fail = True
                c.transfer(b'REJECTED: INVALID TAG' if tag_fail else b'ACCEPTED', 'Phản hồi Server', reverse=True)
                wire.note(f'Sửa số thứ tự bị phát hiện: {tag_fail}')
            else:
                tag_fail = True
        good = accepted == ([True, False] if secured else [True, True]) and total == (1 if secured else 2) and tag_fail
        wire.note(f'Chấp nhận từng lần: {accepted}; số điểm đã cộng: {total}; Client chỉ gửi một lần.')
        cipher = frame[20:-16] if secured else frame[12:-16]
        rows.append(Row('Chỉ mã hóa' if not secured else 'Mã hóa + chống phát lại', (
            Step('Gửi yêu cầu đúng 1 lần', 'Cộng 1 điểm', 'Client yêu cầu máy chủ thực hiện một lần.'),
            Step('Mã hóa + đánh số' if secured else 'Mã hóa, không đánh số', ('Gói #1\n' if secured else 'Bản mã: ')+snippet(cipher,4), 'Số thứ tự được xác thực cùng gói.' if secured else 'Không có cơ chế nhận biết gói đã nhận.'),
            Step('Sao chép gói, gửi lại', ('Gói #1 → #1' if secured else '2 gói giống nhau')+'\n'+snippet(cipher,4), 'Không phải giải mã; relay giữ nguyên các byte đã bắt.'),
            Step('Giải mã và kiểm tra số' if secured else 'Giải mã cả hai gói', f'Tổng cộng: +{total} điểm', 'Nhớ #1 đã xử lý; loại gói trùng.' if secured else 'Thẻ hợp lệ ở cả hai lần; thực hiện hai lần.'),
        ), ('CHỈ XỬ LÝ 1 LẦN' if secured and good else 'BỊ XỬ LÝ 2 LẦN' if not secured and good else 'KẾT QUẢ KHÔNG KHỚP'), 'success' if secured and good else 'danger', good and captured == frame))
    return Scene(rows, wire.log, 'Chống phát lại: bản mã hợp lệ vẫn có thể bị sao chép; máy chủ phải nhớ số thứ tự đã nhận để loại gói trùng.')


DEMOS = [
    ('Mã hóa', 'Người ngoài có đọc được tin nhắn không?', ('Không mã hóa', 'Có mã hóa (AES-GCM)'), encryption, 'AES-256-GCM • bản rõ / bản mã'),
    ('Xác thực', 'Làm sao biết ai đang kết nối là người hợp lệ?', ('Kẻ giả mạo kết nối', 'Người dùng hợp lệ'), authentication, 'PSK + HMAC-SHA256 • xác thực hai chiều'),
    ('Trao đổi khóa', 'Hai bên có thể có cùng khóa mà không gửi khóa bí mật?', ('Phiên kết nối 1', 'Phiên kết nối 2'), exchange, 'X25519 + HKDF-SHA256 + HMAC • dấu vân tay khóa (fingerprint)'),
    ('Toàn vẹn', 'Máy chủ có phát hiện tin nhắn bị sửa trên đường đi?', ('Không kiểm tra toàn vẹn', 'Có kiểm tra toàn vẹn (AES-GCM)'), integrity, 'AES-GCM • thẻ xác thực (authentication tag)'),
    ('Chống phát lại', 'Nếu một gói tin bị sao chép và gửi lại thì sao?', ('Chỉ mã hóa', 'Mã hóa + chống phát lại'), replay, 'AES-GCM + số thứ tự (AAD) • kiểm tra gói trùng'),
]


def run_scene(index, message=MESSAGE, port=PORT):
    with LocalWire(port) as wire:
        if index == 0:
            scene = encryption(wire, message)
        else:
            scene = DEMOS[index][3](wire)
        scene.relay_ports = tuple(wire.relay_ports)
        scene.captures = tuple(tuple(events) for events in wire.capture_groups)
        return scene


# ---- Graphical layer: deliberately hides technical detail until requested. ----
BG = '#F1F5F9'; INK = '#132B41'; MUTED = '#526779'; WHITE = '#FFFFFF'
NAVY = '#153D58'; TEAL = '#0C6C61'; GREEN = '#0B694E'; LIGHTGREEN = '#E8F6EE'
RED = '#A02C32'; LIGHTRED = '#FDEDEE'; BORDER = '#D5DFE8'; SOFT = '#E8EFF5'


class Action(tk.Label):
    def __init__(self, parent, text, command, primary=False):
        self.command = command; self.blocked = False; self.primary = primary
        super().__init__(parent, text=text, bg=TEAL if primary else WHITE,
                         fg=WHITE if primary else INK, padx=10, pady=8,
                         font=('Arial', 11, 'bold'), cursor='hand2', takefocus=True,
                         highlightbackground=TEAL if primary else BORDER, highlightthickness=1)
        for event in ('<Button-1>', '<Return>', '<space>'):
            self.bind(event, self.invoke)
        self.bind('<FocusIn>', lambda e:self.configure(highlightthickness=2))
        self.bind('<FocusOut>', lambda e:self.configure(highlightthickness=1))
    def invoke(self, event=None):
        if not self.blocked:self.command()
    def state(self, flags):
        self.blocked = 'disabled' in flags
        self.configure(bg=SOFT if self.blocked else TEAL if self.primary else WHITE,
                       fg=MUTED if self.blocked else WHITE if self.primary else INK,
                       cursor='arrow' if self.blocked else 'hand2')


# ---- Separate attacker's view. Its input is only WireEvent records, not Scene. ----
ATTACK_DARK='#26364B'; ATTACK_BG='#F5F6F8'; AMBER='#91590D'; AMBER_BG='#FFF3DE'


def visible_text(data):
    """Display text only if the captured bytes themselves decode as text."""
    try:
        out=data.decode('utf-8')
        return out if out and all(ch.isprintable() or ch in '\n\r\t' for ch in out) else None
    except UnicodeDecodeError:
        return None


def response_event(event):
    return event.direction=='Server → Client' and event.label in ('Quyết định xác thực','Quyết định Server','Phản hồi Server')


def observed_summary(index,scenario,events):
    """Interpret public demo protocol fields from bytes captured at the relay."""
    if not events:
        return ('CHỜ BẮT GÓI', 'Chưa có dữ liệu nào được quan sát.', MUTED)
    replies=[visible_text(e.captured) or snippet(e.captured) for e in events if response_event(e)]
    reply = '  •  Phản hồi: '+', '.join(replies) if replies else ''
    if index==0:
        e=events[0]
        if scenario==0:
            return ('ĐỌC ĐƯỢC BẢN RÕ', visible_text(e.captured) or snippet(e.captured), RED)
        # In this known demo frame, nonce and tag are metadata; ciphertext is opaque.
        return ('CHỈ BẮT ĐƯỢC GÓI MÃ HÓA', 'Bản mã: '+snippet(e.captured[12:-16],8)+'\nKhông có khóa để giải mã nội dung.', AMBER)
    if index==1:
        proof_event=next((e for e in events if e.label=='Bằng chứng HMAC Client'),None)
        return ('THẤY THỬ THÁCH VÀ HMAC', ('HMAC Client: '+snippet(proof_event.captured,5) if proof_event else 'Đang quan sát bắt tay.')+'\nKhông thấy khóa chia sẻ trước.'+reply, AMBER)
    if index==2:
        pub=[e for e in events if e.label.startswith('Khóa công khai')]
        desc='  •  '.join(('Client: ' if e.direction.startswith('Client') else 'Server: ')+snippet(e.captured,3) for e in pub)
        return ('CHỈ THẤY KHÓA CÔNG KHAI', desc+'\nKhông có khóa riêng hay khóa phiên trong gói đã bắt.', AMBER)
    if index==3:
        e=next((x for x in events if x.action=='modify'),None)
        if e and scenario==0:
            return ('ĐỌC VÀ THAY ĐỔI ĐƯỢC', (visible_text(e.captured) or snippet(e.captured))+' → '+(visible_text(e.forwarded) or snippet(e.forwarded))+reply, RED)
        if e:
            return ('SỬA BYTE BẢN MÃ, KHÔNG CÓ KHÓA', f'Byte bản mã: {e.captured[12]:02X} → {e.forwarded[12]:02X}  •  Thẻ giữ nguyên'+reply, AMBER)
        return ('BẮT ĐƯỢC GÓI MÃ HÓA', 'Các byte được lưu tại relay.', AMBER)
    e=next((x for x in events if x.action=='replay'),None)
    if e:
        identical=e.captured==e.forwarded
        seq = 'Số thứ tự #'+str(struct.unpack('!Q',e.captured[:8])[0])+'. ' if scenario==1 else ''
        return ('GỬI LẠI GÓI ĐÃ BẮT', seq+('Bản sao giống hệt, không cần giải mã.' if identical else 'Bản sao khác gói đã bắt.')+reply, AMBER)
    return ('ĐÃ BẮT ĐƯỢC GÓI', 'Chưa gửi lại gói.', AMBER)


def event_text(index,scenario,event):
    if not event:return 'Chọn một gói tin ở danh sách để xem dữ liệu.'
    def show_hex(blob):
        return '\n'.join(f'{off:04X}  '+blob[off:off+16].hex(' ').upper() for off in range(0,len(blob),16)) or '(rỗng)'
    raw=event.captured; sent=event.forwarded
    direction=event.direction
    lines=[direction+'  |  '+event.label, f'Payload {len(raw)} byte (không tính TCP/header độ dài).','']
    readable=visible_text(raw)
    if readable is not None:
        lines+=['Đọc trực tiếp từ byte (UTF-8):',readable,'']
    else:
        lines+=['Không đọc được thành văn bản UTF-8.','']
    # The framing is public knowledge in this local protocol; no endpoint state is read.
    encrypted = (index==0 and scenario==1 and event.label.startswith('Nonce')) or (index==2 and 'Bản mã' in event.label) or (index==3 and scenario==1 and not response_event(event)) or (index==4 and not response_event(event))
    payload=raw
    if encrypted and index==4 and scenario==1:
        lines.append('Số thứ tự thấy trên mạng: '+str(struct.unpack('!Q',raw[:8])[0]));payload=raw[8:]
    if encrypted and len(payload)>=28:
        lines+=['Nonce (12 byte): '+payload[:12].hex(' ').upper(),
                'Bản mã: '+payload[12:-16].hex(' ').upper(),
                'Thẻ (16 byte): '+payload[-16:].hex(' ').upper(),'']
    lines+=['BYTE HEX BẮT ĐƯỢC:',show_hex(raw)]
    if event.action in ('modify','modify_replay'):
        lines+=['','BYTE HEX SAU KHI SỬA / GỬI:',show_hex(sent)]
        changed=[i for i,(a,b) in enumerate(zip(raw,sent)) if a!=b]
        lines+=['Vị trí byte thay đổi: '+(', '.join(map(str,changed)) if changed else 'không có')]
        sent_text=visible_text(sent)
        if sent_text is not None:lines+=['Nội dung chuyển tiếp: '+sent_text]
    elif event.action=='replay':
        lines+=['','Gửi lại nguyên các byte này: '+('GIỐNG HỆT' if raw==sent else 'KHÁC NHAU'),'Không có lần gửi mới từ Client.']
    return '\n'.join(lines)


def default_capture_index(index,events):
    if not events:return 0
    for i,e in enumerate(events):
        if (index==1 and e.label=='Bằng chứng HMAC Client') or (index==3 and e.action=='modify') or (index==4 and e.action=='replay'):
            return i
    return 0


class CapturePane(tk.Frame):
    def __init__(self,parent):
        super().__init__(parent,bg=WHITE,highlightbackground=BORDER,highlightthickness=1,padx=11,pady=9)
        self.index=0;self.scenario=0;self.events=()
        self.title=tk.Label(self,text='',font=('Arial',14,'bold'),bg=WHITE,fg=INK,anchor='w',justify='left');self.title.pack(fill='x')
        summary=tk.Frame(self,bg=AMBER_BG,padx=9,pady=7);summary.pack(fill='x',pady=(5,8))
        self.head=tk.Label(summary,text='',font=('Arial',12,'bold'),bg=AMBER_BG,fg=AMBER,anchor='w',justify='left');self.head.pack(fill='x')
        self.observe=tk.Label(summary,text='',font=('Arial',11),bg=AMBER_BG,fg=INK,anchor='w',justify='left',height=4,wraplength=340);self.observe.pack(fill='x')
        summary.bind('<Configure>',lambda e:self.observe.configure(wraplength=max(190,e.width-20)))
        self.head.bind('<Configure>',lambda e:self.head.configure(wraplength=max(190,e.width-3)))
        self.count=tk.Label(self,text='Gói tin đã bắt',font=('Arial',11,'bold'),bg=WHITE,fg=MUTED,anchor='w');self.count.pack(fill='x')
        listframe=tk.Frame(self,bg=WHITE);listframe.pack(fill='x',pady=(3,6))
        self.listbox=tk.Listbox(listframe,height=5,font=('Arial',10),bg='#F0F4F7',fg=INK,selectbackground=TEAL,selectforeground=WHITE,activestyle='none',exportselection=False,highlightthickness=0,relief='flat')
        sc=tk.Scrollbar(listframe,orient='vertical',command=self.listbox.yview);self.listbox.configure(yscrollcommand=sc.set);sc.pack(side='right',fill='y');self.listbox.pack(side='left',fill='both',expand=True)
        self.listbox.bind('<<ListboxSelect>>',self.on_select)
        tk.Label(self,text='Dữ liệu gói đã chọn',font=('Arial',11,'bold'),bg=WHITE,fg=MUTED,anchor='w').pack(fill='x')
        detail=tk.Frame(self,bg=WHITE);detail.pack(fill='both',expand=True,pady=(3,0))
        self.content=tk.Text(detail,height=6,wrap='word',font=('Courier',10),bg='#F0F4F7',fg=INK,padx=7,pady=6,highlightthickness=0,relief='flat')
        sc2=tk.Scrollbar(detail,orient='vertical',command=self.content.yview);self.content.configure(yscrollcommand=sc2.set);sc2.pack(side='right',fill='y');self.content.pack(side='left',fill='both',expand=True)
        self.content.configure(state='disabled')

    def set_data(self,index,scenario,events,title):
        events=tuple(events)
        old=self.listbox.curselection(); previous=self.events; same_demo=(self.index,self.scenario)==(index,scenario)
        self.index=index;self.scenario=scenario;self.events=events;self.title.configure(text=title)
        head,body,color=observed_summary(index,scenario,events)
        self.head.configure(text=head,fg=color);self.observe.configure(text=body)
        self.count.configure(text=f'Gói tin / thao tác quan sát được: {len(events)}')
        self.listbox.delete(0,'end')
        for i,e in enumerate(events):
            direction=e.direction.replace('Client','C').replace('Server','S').replace('Relay','R')
            op={'capture':'Bắt','modify':'Sửa','replay':'Gửi lại','modify_replay':'Sửa/gửi lại'}[e.action]
            self.listbox.insert('end',f'{i+1:02d}  {direction}  {op}  |  {e.label} ({len(e.captured)} B)')
        # Preserve selection as response packets are additionally revealed.
        selected=old[0] if same_demo and old and old[0]<len(events) and tuple(events[:len(previous)])==previous else default_capture_index(index,events)
        if events:self.listbox.selection_set(selected);self.listbox.see(selected)
        self.on_select()

    def on_select(self,event=None):
        sel=self.listbox.curselection();item=self.events[sel[0]] if sel and sel[0]<len(self.events) else None
        content=event_text(self.index,self.scenario,item)
        self.content.configure(state='normal');self.content.delete('1.0','end');self.content.insert('1.0',content);self.content.configure(state='disabled');self.content.yview_moveto(0)


class AttackerView(tk.Frame):
    """Independent UI boundary: receives visible packet groups only."""
    def __init__(self,parent,popout=None):
        super().__init__(parent,bg=ATTACK_BG)
        header=tk.Frame(self,bg=ATTACK_DARK,padx=13,pady=9);header.pack(fill='x')
        self.title=tk.Label(header,text='GÓC NHÌN KẺ TẤN CÔNG',font=('Arial',15,'bold'),bg=ATTACK_DARK,fg=WHITE,anchor='w');self.title.pack(side='left')
        if popout:
            button=Action(header,'Mở cửa sổ riêng',popout);button.pack(side='right')
        self.note=tk.Label(self,text='Chỉ các byte đi qua Relay TCP localhost; không có khóa bí mật, log nội bộ hay dữ liệu giải mã tại máy chủ.',font=('Arial',10),bg=ATTACK_BG,fg=MUTED,anchor='w',justify='left',wraplength=850);self.note.pack(fill='x',padx=3,pady=(6,5))
        self.note.bind('<Configure>',lambda e:self.note.configure(wraplength=max(230,e.width-3)))
        body=tk.Frame(self,bg=ATTACK_BG);body.pack(fill='both',expand=True)
        body.columnconfigure(0,weight=1,uniform='captures');body.columnconfigure(1,weight=1,uniform='captures');body.rowconfigure(0,weight=1)
        self.panes=[CapturePane(body),CapturePane(body)]
        for i,pane in enumerate(self.panes):pane.grid(row=0,column=i,sticky='nsew',padx=(0,5) if i==0 else (5,0))
        self.notice=tk.Label(self,text='Chạy thực nghiệm để bắt gói.',font=('Arial',10),bg=ATTACK_BG,fg=MUTED,anchor='w',justify='left',wraplength=850);self.notice.pack(fill='x',pady=5)
        self.notice.bind('<Configure>',lambda e:self.notice.configure(wraplength=max(230,e.width-3)))
        self.signature=None

    def load(self,index,groups,running=False):
        groups=tuple(tuple(group) for group in groups)
        signature=(index,groups,running)
        if signature==self.signature:return
        self.signature=signature
        self.title.configure(text='KẺ TẤN CÔNG  /  '+DEMOS[index][0])
        for i,pane in enumerate(self.panes):pane.set_data(index,i,groups[i] if i<len(groups) else (),DEMOS[index][2][i])
        count=sum(map(len,groups))
        self.notice.configure(text=(f'Đã quan sát {count} sự kiện. Chọn gói bên trên để xem byte HEX, bản rõ (nếu đọc được) hoặc thao tác trên gói.' if count else 'Chưa có gói. Chạy minh họa (hoặc đến bước Đường truyền trong chế độ từng bước).')+' Nhãn gói được diễn giải theo giao thức demo.')


class App:
    """Four-step annotated visual flow with automatic or manual reveal."""
    def __init__(self, root):
        self.root = root
        self.index = 0
        self.results = {}
        self.bus = queue.Queue()
        self.running = False
        self.visible_steps = 0
        self.token = 0
        self.manual = False
        self.scene = None
        self.display_error = ''
        self.view = 'flow'
        self.attack_window = None
        self.attack_pop = None
        root.title('Mini VPN Visual Lab — hai góc nhìn')
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        root.geometry(f'{min(1320,sw-45)}x{min(820,sh-80)}')
        root.minsize(min(950,sw-45), min(620,sh-80)); root.configure(bg=BG)
        self.build()
        self.select(0)
        root.after(60, self.poll)

    def label(self, parent, text, size=12, fg=INK, bg=BG, bold=False, **kwargs):
        return tk.Label(parent, text=text, font=('Arial', size, 'bold' if bold else 'normal'), fg=fg, bg=bg, **kwargs)

    def build(self):
        header = tk.Frame(self.root, bg=NAVY, padx=20, pady=10); header.pack(fill='x')
        self.label(header, 'Mini VPN Visual Lab', 21, WHITE, NAVY, True).pack(side='left')
        self.label(header, '5 cơ chế bảo mật • Thực nghiệm TCP nội bộ', 11, '#C9E4ED', NAVY).pack(side='right')
        nav = tk.Frame(self.root,bg=WHITE,padx=14,pady=5,highlightbackground=BORDER,highlightthickness=1); nav.pack(fill='x')
        self.buttons = []
        for i,(title,*_) in enumerate(DEMOS):
            b = Action(nav, title, lambda n=i: self.select(n))
            b.pack(side='left', fill='x', expand=True, padx=3)
            self.buttons.append(b)
        main = tk.Frame(self.root,bg=BG,padx=16,pady=9); main.pack(fill='both',expand=True)
        heading = tk.Frame(main,bg=BG); heading.pack(fill='x')
        self.title = self.label(heading,'',20,INK,BG,True,anchor='w'); self.title.pack(side='left')
        self.question = self.label(heading,'',12,MUTED,BG,anchor='w',justify='left'); self.question.pack(side='left',padx=(15,0),fill='x',expand=True)
        actions = tk.Frame(main,bg=BG); actions.pack(fill='x',pady=(7,7)); self.actions=actions
        self.run = Action(actions,'Chạy minh họa',self.start,primary=True); self.run.configure(width=14); self.run.pack(side='left',padx=(0,6))
        self.step_button = Action(actions,'Chạy từng bước',self.step_action); self.step_button.configure(width=14); self.step_button.pack(side='left',padx=(0,8))
        self.more = Action(actions,'Chi tiết kỹ thuật',self.details); self.more.pack(side='right',padx=(5,0))
        self.copy = Action(actions,'Sao chép bộ lọc',self.copy_filter); self.copy.pack(side='right')
        self.message_var = tk.StringVar(value=MESSAGE)
        self.input_frame = tk.Frame(actions,bg=BG)
        self.label(self.input_frame,'Tin mẫu:',11,MUTED,BG).pack(side='left',padx=(0,4))
        self.input = tk.Entry(self.input_frame,textvariable=self.message_var,width=14,font=('Arial',11),bg=WHITE,fg=INK,insertbackground=INK,disabledbackground=SOFT,disabledforeground=MUTED,highlightbackground=BORDER,highlightcolor=TEAL,highlightthickness=1,relief='flat'); self.input.pack(side='left',fill='x',expand=True,padx=(0,5),ipady=5)
        # Two distinct screens share the experiment; only flow receives endpoint state.
        viewbar=tk.Frame(main,bg=BG);viewbar.pack(fill='x',pady=(0,7))
        self.view_flow=Action(viewbar,'1. Luồng xử lý',lambda:self.show_view('flow'));self.view_flow.pack(side='left',padx=(0,6))
        self.view_attack=Action(viewbar,'2. Góc nhìn kẻ tấn công',lambda:self.show_view('attack'));self.view_attack.pack(side='left')
        self.pop_button=Action(viewbar,'Mở cửa sổ kẻ tấn công',self.open_attack_window);self.pop_button.pack(side='right')
        self.flow=tk.Frame(main,bg=BG);self.flow.pack(fill='both',expand=True)
        self.attacker=AttackerView(main)
        # An explicit topology explains where the observation happens.
        strip = tk.Frame(self.flow,bg='#E4EDF4',padx=10,pady=6); strip.pack(fill='x',pady=(0,7))
        self.label(strip,'Client  →  Relay TCP (kẻ quan sát giả lập)  →  Server',11,NAVY,'#E4EDF4',True,anchor='w').pack(fill='x')
        self.label(strip,'Relay sao chép byte đang truyền, có thể sửa hoặc phát lại. Mở Góc nhìn kẻ tấn công để xem các byte bị bắt.',10,MUTED,'#E4EDF4',anchor='w',justify='left').pack(fill='x')
        board = tk.Frame(self.flow,bg=BG); board.pack(fill='both',expand=True)
        self.canvas = tk.Canvas(board,background=BG,highlightthickness=0,yscrollincrement=18); self.canvas.pack(side='left',fill='both',expand=True)
        scrollbar = tk.Scrollbar(board,orient='vertical',command=self.canvas.yview); scrollbar.pack(side='right',fill='y'); self.canvas.configure(yscrollcommand=scrollbar.set)
        self.canvas.bind('<Configure>',lambda e:self.draw())
        self.canvas.bind('<MouseWheel>',self.scroll)
        self.canvas.bind('<Button-4>',lambda e:self.canvas.yview_scroll(-2,'units'))
        self.canvas.bind('<Button-5>',lambda e:self.canvas.yview_scroll(2,'units'))
        box=tk.Frame(self.flow,bg=WHITE,padx=12,pady=8,highlightbackground=BORDER,highlightthickness=1); box.pack(fill='x',pady=(6,0))
        self.takeaway=self.label(box,'',12,INK,WHITE,True,justify='left',anchor='w',wraplength=900); self.takeaway.pack(fill='x')
        box.bind('<Configure>',lambda e:self.takeaway.configure(wraplength=max(240,e.width-26)))
        self.status=self.label(self.flow,'',10,MUTED,BG,anchor='w'); self.status.pack(fill='x',pady=(4,0))
        self.show_view('flow')

    def update_view_controls(self):
        for button,selected in ((self.view_flow,self.view=='flow'),(self.view_attack,self.view=='attack')):
            button.configure(bg=TEAL if selected else WHITE,fg=WHITE if selected else INK,highlightbackground=TEAL if selected else BORDER)
        if self.view=='flow':
            if not self.more.winfo_manager():self.more.pack(side='right',padx=(5,0),before=self.copy)
            if self.index==0:
                if not self.input_frame.winfo_manager():self.input_frame.pack(side='left',fill='x',expand=True)
            else:self.input_frame.pack_forget()
        else:
            # The attack-side UI must not display the original editable message or internal endpoint logs.
            self.more.pack_forget();self.input_frame.pack_forget()

    def show_view(self,view):
        self.view=view
        self.flow.pack_forget();self.attacker.pack_forget()
        if view=='flow':self.flow.pack(fill='both',expand=True)
        else:self.attacker.pack(fill='both',expand=True)
        self.update_view_controls();self.sync_attack()
        if view=='flow':self.root.after_idle(self.draw)

    def open_attack_window(self):
        if self.attack_window and self.attack_window.winfo_exists():
            self.attack_window.deiconify();self.attack_window.lift();self.sync_attack();return
        self.attack_window=tk.Toplevel(self.root);self.attack_window.title('Mini VPN — Giao diện kẻ tấn công')
        sw,sh=self.root.winfo_screenwidth(),self.root.winfo_screenheight()
        self.attack_window.geometry(f'{min(1080,sw-50)}x{min(670,sh-100)}+35+45');self.attack_window.minsize(min(820,sw-55),min(520,sh-110))
        self.attack_window.configure(bg=ATTACK_BG)
        self.attack_pop=AttackerView(self.attack_window);self.attack_pop.pack(fill='both',expand=True,padx=12,pady=12)
        def close():
            self.attack_window.destroy();self.attack_window=None;self.attack_pop=None
        self.attack_window.protocol('WM_DELETE_WINDOW',close)
        self.show_view('flow');self.sync_attack();self.attack_window.lift()

    def capture_groups_visible(self):
        # During stepwise playback, reveal observation at step 3, response at step 4.
        if not self.scene:return ((),())
        groups=[]
        for i,group in enumerate(self.scene.captures):
            if self.visible_steps<4*i+3:groups.append(())
            elif self.visible_steps<4*i+4:groups.append(tuple(e for e in group if not response_event(e)))
            else:groups.append(tuple(group))
        return tuple(groups)

    def sync_attack(self):
        groups=self.capture_groups_visible()
        self.attacker.load(self.index,groups,self.running)
        if self.attack_pop is not None:self.attack_pop.load(self.index,groups,self.running)

    def scroll(self,event):
        if event.delta:
            direction = -1 if event.delta>0 else 1
            self.canvas.yview_scroll(direction*2,'units')

    def select(self,index):
        if self.running:return
        self.token+=1
        self.index=index; self.scene=self.results.get(index); self.visible_steps=8 if self.scene else 0; self.display_error=''
        for i,b in enumerate(self.buttons):
            b.configure(bg=TEAL if i==index else WHITE,fg=WHITE if i==index else INK,highlightbackground=TEAL if i==index else BORDER)
        name,question,*_=DEMOS[index]
        self.title.configure(text=name); self.question.configure(text=question)
        self.update_view_controls()
        self.takeaway.configure(text=self.scene.summary if self.scene else 'Nhấn Chạy minh họa hoặc Chạy từng bước để xem dữ liệu đi qua 4 vai trò.')
        checked='ĐẠT' if self.scene and all(r.passed for r in self.scene.rows) else 'CHƯA ĐẠT' if self.scene else 'Sẵn sàng'
        self.status.configure(text=checked+'  •  TCP localhost:5060  •  Wireshark: lo0  •  Mô phỏng, không phải VPN hoàn chỉnh')
        self.canvas.yview_moveto(0); self.draw();self.sync_attack()

    def start(self,manual=False):
        if self.running:return
        msg=self.message_var.get().strip()
        if self.index==0 and (not msg or len(msg)>36):
            messagebox.showwarning('Tin nhắn','Nhập thông điệp mẫu từ 1 đến 36 ký tự (không dùng mật khẩu thật).');return
        self.token+=1; self.manual=manual; self.running=True; self.scene=None; self.visible_steps=0; self.display_error=''
        self.run.state(['disabled']);self.step_button.state(['disabled']);self.more.state(['disabled']);self.input.configure(state='disabled')
        self.takeaway.configure(text='Đang thực nghiệm với Client, Relay và Server…')
        self.status.configure(text='Đang chạy TCP trên 127.0.0.1:5060…'); self.canvas.yview_moveto(0);self.draw();self.sync_attack()
        index=self.index
        def worker():
            try:self.bus.put(('ok',index,run_scene(index,msg)))
            except Exception as e:self.bus.put(('error',index,f'{type(e).__name__}: {e}'))
        threading.Thread(target=worker,daemon=True).start()

    def step_action(self):
        if not self.running:self.start(manual=True)
        elif self.manual and self.scene:self.reveal_next(self.token)

    def poll(self):
        try:
            kind,index,data=self.bus.get_nowait()
            if kind=='ok':
                self.scene=data;self.results[index]=data
                if self.manual:
                    self.step_button.configure(text='Bước tiếp');self.step_button.state(['!disabled'])
                self.reveal_next(self.token)
            else:
                self.display_error=data;self.takeaway.configure(text='Không chạy được. Kiểm tra môi trường hoặc cổng 5060.')
                self.status.configure(text=data);self.finish();self.draw();self.sync_attack()
        except queue.Empty:pass
        self.root.after(60,self.poll)

    def reveal_next(self,token):
        if token!=self.token or not self.running or not self.scene:return
        self.visible_steps+=1
        if self.visible_steps>=8:
            self.visible_steps=8; self.takeaway.configure(text=self.scene.summary)
            all_ok=all(r.passed for r in self.scene.rows)
            self.status.configure(text=('ĐẠT — cả hai tình huống đúng kỳ vọng' if all_ok else 'CHƯA ĐẠT — xem Chi tiết kỹ thuật')+'  •  TCP localhost:5060')
            self.finish(); self.draw();self.sync_attack()
            if self.view=='flow' and self.canvas.winfo_height()<getattr(self,'board_height',445):self.canvas.yview_moveto(1)
            return
        row,stage=divmod(self.visible_steps-1,4)
        current=self.scene.rows[row].cells[stage]
        self.takeaway.configure(text=f'{("Người gửi", "Cơ chế bảo mật", "Đường truyền", "Máy chủ")[stage]}: {current.detail}')
        self.status.configure(text=f'Tình huống {row+1}/2  •  Bước {stage+1}/4  •  '+('Nhấn Bước tiếp để trình bày tiếp' if self.manual else 'Đang minh họa…'))
        self.draw();self.sync_attack()
        if self.view=='flow' and row==1 and self.canvas.winfo_height()<getattr(self,'board_height',445):self.canvas.yview_moveto(1)
        if not self.manual:self.root.after(660,lambda:self.reveal_next(token))

    def finish(self):
        self.running=False;self.run.state(['!disabled']);self.step_button.configure(text='Chạy từng bước');self.step_button.state(['!disabled']);self.more.state(['!disabled']);self.input.configure(state='normal')

    def wireshark_filter(self):
        ports = (PORT,) + (self.scene.relay_ports if self.scene else ())
        return 'tcp.len > 0 && (' + ' || '.join(f'tcp.port == {p}' for p in dict.fromkeys(ports)) + ')'

    def copy_filter(self):
        self.root.clipboard_clear();self.root.clipboard_append(self.wireshark_filter())
        msg='Đã sao chép bộ lọc. '+('Lọc được cả hai nhánh TCP của lần chạy này.' if self.scene else 'Bắt gói lo0 trước khi chạy; sao chép lại bộ lọc sau khi chạy.')
        self.status.configure(text=msg)
        if self.view=='attack':self.attacker.notice.configure(text=msg)

    def details(self):
        win=tk.Toplevel(self.root);win.title('Chi tiết kỹ thuật / bằng chứng thực nghiệm');win.geometry('900x570')
        text=tk.Text(win,wrap='word',font=('Menlo' if self.root.tk.call('tk','windowingsystem')=='aqua' else 'TkFixedFont',11),padx=12,pady=12)
        scrollbar=tk.Scrollbar(win,orient='vertical',command=text.yview);scrollbar.pack(side='right',fill='y');text.pack(fill='both',expand=True);text.configure(yscrollcommand=scrollbar.set)
        lines=[DEMOS[self.index][4], 'Wireshark trên macOS: lo0 | '+self.wireshark_filter()+' (cổng relay thực tế sau khi chạy).',
               'Mỗi phiên có hai kết nối TCP localhost. Client gửi đến relay thật; relay đọc frame nhận được và chuyển tiếp tới Server. Relay mô phỏng một điểm quan sát trên đường truyền; không bắt lưu lượng bên ngoài.',
               'Giá trị HEX trong sơ đồ được rút gọn từ byte đã truyền. Log ghi đầy đủ payload (không ghi khóa bí mật).',
               'Đóng gói truyền TCP: độ dài 4 byte + payload; AES-GCM dùng nonce 12 byte, bản mã, tag 16 byte. Không phải giao thức VPN hoàn chỉnh.']
        if self.index==2:lines.append('Fingerprint là SHA-256 rút gọn để đối chiếu khóa; không phải khóa bí mật được gửi. HMAC xác thực transcript với PSK.')
        if self.index==4:lines.append('Relay gửi lại gói đã chụp, không yêu cầu Client gửi lại. Số thứ tự là AAD; kiểm tra thẻ trước khi kiểm tra trùng.')
        if self.scene:
            lines+=['',*[f'{r.title}: {"ĐẠT" if r.passed else "CHƯA ĐẠT"} — {r.result}' for r in self.scene.rows],'',*self.scene.log]
        elif self.display_error:lines+=['',self.display_error]
        else:lines+=['','Chưa có kết quả thực nghiệm.']
        text.insert('1.0','\n'.join(lines));text.configure(state='disabled')

    def draw(self):
        if self.view!='flow':return
        c=self.canvas;c.delete('all');w=max(c.winfo_width(),100);viewport=max(c.winfo_height(),100)
        if w<650 or viewport<100:return
        h=max(445,viewport);self.board_height=h;c.configure(scrollregion=(0,0,w,h))
        pad=9;gap=23;cw=(w-2*pad-3*gap)/4;xs=[pad+j*(cw+gap) for j in range(4)]
        headings=('1. NGƯỜI GỬI','2. CƠ CHẾ BẢO MẬT','3. ĐƯỜNG TRUYỀN','4. MÁY CHỦ')
        for x,head in zip(xs,headings):c.create_text(x+cw/2,12,text=head,font=('Arial',11,'bold'),fill=NAVY,width=cw-5,justify='center')
        y_start=27;row_gap=9;rh=(h-y_start-row_gap-3)/2
        active=self.visible_steps-1 if self.running and self.scene else -1
        for r in range(2):
            y=y_start+r*(rh+row_gap)
            c.create_rectangle(1,y,w-1,y+rh,fill=WHITE,outline=BORDER,width=1)
            row=self.scene.rows[r] if self.scene else None
            title=row.title if row else DEMOS[self.index][2][r]
            c.create_text(10,y+12,anchor='w',text=title,font=('Arial',12,'bold'),fill=INK,width=w-20)
            card_y=y+25;card_h=rh-53
            complete=row is not None and self.visible_steps>=4*(r+1)
            tone=GREEN if row and row.tone=='success' else RED if row else MUTED
            tint=LIGHTGREEN if row and row.tone=='success' else LIGHTRED if row else SOFT
            for j,x in enumerate(xs):
                show=row is not None and self.visible_steps>r*4+j
                is_active=show and active==r*4+j
                fill=('#F7FAFC','#E6F2F6','#FFF2DD',tint)[j] if show else '#F4F6F8'
                outline=TEAL if is_active else BORDER
                c.create_rectangle(x,card_y,x+cw,card_y+card_h,fill=fill,outline=outline,width=2 if is_active else 1)
                if show:
                    step=row.cells[j]
                    # Measure actual wrapped text and reserve room before choosing font size.
                    header=c.create_text(x+cw/2,card_y+8,anchor='n',text=step.title,font=('Arial',11,'bold'),fill=NAVY,width=cw-14,justify='center')
                    head_bottom=c.bbox(header)[3]
                    detail=c.create_text(x+cw/2,card_y+card_h-8,anchor='s',text=step.detail,font=('Arial',10),fill=MUTED,width=cw-13,justify='center')
                    detail_top=c.bbox(detail)[1]
                    if detail_top<head_bottom+35:
                        c.itemconfigure(detail,font=('Arial',9));detail_top=c.bbox(detail)[1]
                    value_y=(head_bottom+detail_top)/2
                    color=('#14354D',TEAL,'#8A5310',tone)[j]
                    value=c.create_text(x+cw/2,value_y,text=step.value,font=('Arial',13,'bold'),fill=color,width=cw-14,justify='center')
                    while c.bbox(value)[1]<head_bottom+2 or c.bbox(value)[3]>detail_top-2:
                        fs=int(c.itemcget(value,'font').split()[-2])
                        if fs<=9:break
                        c.itemconfigure(value,font=('Arial',fs-1,'bold'))
                else:
                    c.create_text(x+cw/2,card_y+card_h/2,text='Chờ bước này…',font=('Arial',11),fill=MUTED,width=cw-12,justify='center')
                if j<3:
                    flow_visible=row is not None and self.visible_steps>r*4+j+1
                    c.create_line(x+cw+3,card_y+card_h/2,x+cw+gap-3,card_y+card_h/2,fill=TEAL if flow_visible else BORDER,width=2,arrow='both' if self.index==2 else 'last')
            result=row.result if complete else 'Đang minh họa…' if row and self.visible_steps>r*4 else 'Chưa thực hiện'
            c.create_rectangle(9,y+rh-23,w-9,y+rh-4,fill=tint if complete else SOFT,outline='')
            c.create_text(w/2,y+rh-13,text=result,font=('Arial',10,'bold'),fill=tone if complete else MUTED,width=w-24)


def self_test():
    for i,(name,*_) in enumerate(DEMOS):
        s=run_scene(i,port=0)
        assert len(s.rows)==2 and len(s.captures)==2 and all(s.captures) and all(r.passed and len(r.cells)==4 for r in s.rows), (name,s.log)
        print(f'{name}: OK — ' + ' | '.join(r.result for r in s.rows))
    # Re-running uses fresh session keys/nonce; test rapid fixed-port rebinding.
    for i in range(5):
        s=run_scene(i,port=PORT)
        assert all(r.passed for r in s.rows)
    print('5/5 cơ chế, 10/10 tình huống đạt; kiểm tra cổng cố định thành công.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true', help='Chạy thực nghiệm thật không mở cửa sổ')
    args=parser.parse_args()
    if args.self_test: self_test(); return
    root=tk.Tk(); App(root); root.mainloop()


if __name__ == '__main__':main()
