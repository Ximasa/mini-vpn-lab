#!/usr/bin/env python3
"""Mini VPN Visual Lab — 5 cơ chế, sơ đồ tương tác, TCP localhost.
Python >= 3.10, Tkinter, cryptography.
python gui_v4.py | python gui_v4.py --self-test
Educational local lab only; not a VPN or a production payment system.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import tkinter as tk
from tkinter import messagebox
from dataclasses import dataclass
from contextlib import ExitStack

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HOST = "127.0.0.1"
MESSAGE = "Chuyển 100.000đ cho An"
ORIGINAL = 100000
NAMES = ["Mã hóa", "Xác thực", "Trao đổi khóa", "Toàn vẹn", "Chống phát lại"]
QUESTIONS = [
    "Người ngoài có đọc được nội dung trên đường truyền không?",
    "Máy chủ phân biệt người dùng thật và kẻ giả mạo như thế nào?",
    "Hai đầu kết nối làm thế nào có cùng khóa bí mật mà không gửi khóa đó?",
    "Máy chủ làm thế nào biết dữ liệu bị sửa trên đường truyền?",
    "Gói tin hợp lệ bị sao chép và gửi lại thì có được xử lý lần nữa không?",
]
MODES = [
    ("Không mã hóa", "Bật mã hóa · AES-GCM"),
    ("Không xác thực", "Bật xác thực · PSK + HMAC"),
    ("Gửi khóa trực tiếp (không an toàn)", "X25519 + HKDF"),
    ("Không kiểm tra", "Bật kiểm tra · HMAC-SHA256"),
    ("Không chống phát lại", "Bật chống phát lại"),
]
START_LABELS = ["Gửi thông điệp", "An kết nối", "Thiết lập khóa phiên", "Gửi yêu cầu", "Gửi yêu cầu mới"]
ATTACK_LABELS = ["Thử đọc dữ liệu", "Giả mạo An", "Thử giải mã dữ liệu", "Sửa rồi gửi tới máy chủ", "Gửi lại gói đã bắt"]
EXPLAIN = [
    "Mã hóa biến bản rõ thành bản mã. Chỉ bên giữ khóa phù hợp mới giải mã được.",
    "Tên An không đủ để chứng minh danh tính. Máy chủ cần kiểm tra bằng chứng HMAC từ khóa đã chia sẻ.",
    "Khóa công khai có thể truyền qua mạng. Hai bên tự tính khóa phiên từ khóa riêng của mình và khóa công khai của đối tác.",
    "HMAC là thẻ kiểm tra có khóa. Máy chủ tính lại thẻ từ nội dung thực nhận; nếu khác thẻ gửi kèm, gói bị từ chối.",
    "Máy chủ kiểm tra thẻ AES-GCM rồi kiểm tra số thứ tự đã nhận. Gói phát lại đúng y nguyên vẫn bị chặn nếu số đã dùng.",
]
def b64(b):
    return base64.b64encode(b).decode("ascii")
def mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()
def fresh_key():
    return AESGCM.generate_key(bit_length=256)
def encrypt(key, plain, aad=b""):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plain, aad)
def decrypt(key, frame, aad=b""):
    return AESGCM(key).decrypt(frame[:12], frame[12:], aad)
def short_key(key):
    return hashlib.sha256(key).hexdigest()[:12].upper()
def json_bytes(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
def money(n):
    return f"{n:,}".replace(",", ".") + "đ"
def payment(n):
    return f"Chuyển {money(n)} cho An"
def request(n):
    return json_bytes({"to": "An", "amount": n})
def parse_amount(packet):
    obj = json.loads(packet)
    if obj["to"] != "An" or type(obj["amount"]) is not int or not 1 <= obj["amount"] <= 999999999:
        raise ValueError("Dữ liệu giao dịch không hợp lệ")
    return obj["amount"]
def amount_text(packet):
    return payment(parse_amount(packet))
def public(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def derive(private, other, salt):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    shared = private.exchange(X25519PublicKey.from_public_bytes(other))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"mini-vpn-lab-v4").derive(shared)
def encrypted_fields(frame, prefix=""):
    return [
        (prefix+"Nonce (giá trị dùng một lần)", b64(frame[:12])),
        (prefix+"Bản mã thực tế", b64(frame[12:-16])),
        (prefix+"Thẻ xác thực", b64(frame[-16:])),
    ]

@dataclass(frozen=True)
class Capture:
    direction: str
    name: str
    data: bytes
    forwarded: bytes | None = None

class Wire:
    """Two real TCP connections, bound exclusively to localhost.
    Relay can retain bytes it received and emit those same bytes later.
    None of the demo keys are passed to this object.
    """
    def __init__(self):
        self.stack = ExitStack()
        self.events = []
        self.pending = None
        try:
            self.client, self.relay_in, p1 = self._pair()
            self.relay_out, self.server, p2 = self._pair()
            self.ports = (p1, p2)
        except BaseException:
            self.close()
            raise
    def _pair(self):
        listener = self.stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.settimeout(2)
        listener.bind((HOST, 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        client = self.stack.enter_context(socket.create_connection((HOST, port), timeout=2))
        server, _ = listener.accept()
        self.stack.enter_context(server)
        server.settimeout(2)
        return client, server, port
    def close(self):
        self.stack.close()
    @staticmethod
    def exact(sock, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n-len(buf))
            if not chunk:
                raise ConnectionError("Kết nối localhost đã đóng.")
            buf.extend(chunk)
        return bytes(buf)
    def leg(self, sender, receiver, payload):
        if len(payload) > 65536:
            raise ValueError("Gói quá lớn.")
        sender.sendall(struct.pack("!I", len(payload)) + payload)
        n = struct.unpack("!I", self.exact(receiver, 4))[0]
        if n > 65536:
            raise ValueError("Frame không hợp lệ.")
        return self.exact(receiver, n)
    def capture(self, packet, name):
        data = self.leg(self.client, self.relay_in, packet)
        self.pending = data
        self.events.append(Capture("Client → Relay", name, data))
        return data
    def forward(self, packet=None, name="Chuyển tiếp"):
        if self.pending is None:
            raise ValueError("Relay chưa bắt được gói.")
        data = self.pending if packet is None else packet
        got = self.leg(self.relay_out, self.server, data)
        self.events.append(Capture("Relay → Server", name, got, self.pending))
        return got
    def send(self, packet, name):
        self.capture(packet, name)
        return self.forward(name=name)
    def reply(self, packet, name):
        first = self.leg(self.server, self.relay_out, packet)
        received = self.leg(self.relay_in, self.client, first)
        self.events.append(Capture("Server → Client (qua Relay)", name, first))
        return received
    def response(self, response):
        return self.reply(response.encode("utf-8"), "Phản hồi máy chủ").decode("utf-8")


STEPS = ("Kết nối", "Xử lý bảo mật", "Truyền dữ liệu", "Tấn công", "Máy chủ kiểm tra", "Phản hồi")
DEMO_KEY = "VPN123"
def password_key(text, salt):
    """Derive a 32-byte demo key independently at each endpoint, using public salt."""
    if not text:
        raise ValueError("Hãy nhập khóa bí mật của vai trò này.")
    return PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=100_000).derive(text.encode("utf-8"))

class Experiment:
    """A strictly user-driven experiment with a real localhost TCP relay.

    Stage 3 captures, not delivers, except replay where a legitimate baseline
    must be accepted first. Stage 4 allows only operations on captured bytes;
    stage 5 checks what the server actually received; stage 6 transmits response.
    """
    def __init__(self,index,secure):
        self.index=index; self.secure=secure; self.stage=0
        self.wire=None; self.packet=None; self.relay_copy=None; self.outgoing=None
        self.captured=False; self.attacked=False; self.action=""; self.accepted=None
        self.client=[]; self.network=[]; self.server=[]; self.observed=[]; self.attack_result=[]
        self.timeline=[]; self.salt=os.urandom(16); self.challenge=None
        self.message=MESSAGE; self.amount=ORIGINAL; self.identity="An"
        self.actual_tag=None; self.expected_tag=None
        self.ck=None; self.sk=None; self.private_a=None; self.private_b=None
        self.public_a=None; self.public_b=None; self.public_seen_b=None
        self.count=0;self.total=0;self.seen=set();self.seq=1;self.baseline_accepted=None;self.replay_received=None
        self.status="Chưa kết nối";self.tone="neutral";self.response=None;self.server_password=None
    def need(self,stage):
        if self.stage!=stage:raise ValueError("Hãy thực hiện đúng thứ tự các bước.")
    def add(self,text):
        self.timeline.append(text)
    def close(self):
        if self.wire:self.wire.close();self.wire=None
    def connect(self):
        self.need(0)
        self.wire=Wire()
        p_relay,p_server=self.wire.ports
        self.client=[("TCP đã kết nối",f"127.0.0.1:{self.wire.client.getsockname()[1]}"),("Đích thực tế","Relay · cổng "+str(p_relay))]
        self.network=[("Hai nhánh TCP thật",f"Client → Relay :{p_relay}\nRelay → Server :{p_server}"),("Trạng thái","Chưa gửi nội dung.")]
        self.server=[("Máy chủ nhận trên cổng",f"127.0.0.1:{p_server}"),("Kết nối","Đã chấp nhận kết nối từ Relay.")]
        self.add(f"1. Client → Relay :{p_relay}; Relay → Server :{p_server} — kết nối TCP thành công.")
        self.status="Đã kết nối. Nhập khóa của hai đầu và bấm xử lý bảo mật."
        self.stage=1
    def prepare(self,message,client_password,amount=100000):
        self.need(1)
        self.message=message.strip()
        if self.index in (0,2) and not self.message:raise ValueError("Hãy nhập nội dung muốn gửi.")
        if self.index in (0,2) and len(self.message.encode())>240:raise ValueError("Nội dung tối đa 240 byte.")
        if self.index in (3,4):
            if not 1<=amount<=999999999:raise ValueError("Số tiền từ 1 đến 999999999.")
            self.amount=amount;self.message=payment(amount)
        i=self.index
        if i==0:
            raw=self.message.encode()
            if self.secure:
                self.ck=password_key(client_password,self.salt)
                self.packet=self.salt+encrypt(self.ck,raw,self.salt)
                self.client=[("Thông điệp gốc",self.message),("Khóa AES dẫn xuất từ khóa vừa nhập",short_key(self.ck)+" (mã nhận diện)"),("Bản mã tạo tại Client",b64(self.packet[28:-16]))]
            else:
                self.packet=raw;self.client=[("Thông điệp gốc",self.message),("Không mã hóa","Giữ nguyên nội dung.")]
        elif i==1:
            if self.secure:
                if not client_password:raise ValueError("Nhập khóa xác thực của An.")
                # Challenge is an actual reverse TCP message sent by the server.
                self.challenge=os.urandom(16)
                got=self.wire.reply(self.salt+self.challenge,"Thử thách xác thực từ Server")
                self.ck=password_key(client_password,got[:16])
                proof=mac(self.ck,b"AUTH|An|"+got)
                self.packet=json_bytes({"id":"An","proof":b64(proof)})
                self.client=[("Danh tính","An"),("Thử thách Server gửi",b64(got[16:])),("Bằng chứng tạo từ khóa đã nhập",b64(proof))]
                self.server=[("Thử thách vừa gửi cho Client",b64(self.challenge)),("Trạng thái","Chờ bằng chứng xác thực.")]
                self.add("2. Server → Client: gửi thử thách ngẫu nhiên và salt công khai.")
            else:
                self.packet=b"An";self.client=[("Danh tính tự khai báo","An"),("Bằng chứng","Không yêu cầu.")]
        elif i==2:
            if self.secure:
                self.private_a=X25519PrivateKey.generate();self.private_b=X25519PrivateKey.generate()
                self.public_a=public(self.private_a);self.public_b=public(self.private_b)
                self.client=[("Khóa riêng A","Được tạo và giữ tại Client."),("Khóa công khai A",b64(self.public_a))]
                self.server=[("Khóa riêng B","Được tạo và giữ tại Server."),("Khóa công khai B",b64(self.public_b))]
            else:
                self.ck=fresh_key()
                self.client=[("Khóa phiên 256 bit vừa tạo",b64(self.ck)),("Cách thiết lập","Gửi trực tiếp khóa qua mạng (cố ý không an toàn).")]
        elif i==3:
            raw=request(self.amount)
            if self.secure:
                self.ck=password_key(client_password,self.salt)
                tag=mac(self.ck,self.salt+raw);self.packet=self.salt+tag+raw
                self.client=[("Nội dung gốc",self.message),("Dấu kiểm tra HMAC tạo từ khóa và nội dung",b64(tag))]
            else:
                self.packet=raw;self.client=[("Nội dung gốc",self.message),("Không kiểm tra toàn vẹn","Không kèm dấu kiểm tra.")]
        else:
            self.ck=password_key(client_password,self.salt)
            header=self.salt+struct.pack("!Q",self.seq)
            self.packet=header+encrypt(self.ck,request(self.amount),header)
            self.client=[("Yêu cầu gốc",self.message),("Số thứ tự gói tin","#1"),("Bảo vệ gói tin","AES-GCM xác thực số thứ tự và nội dung.")]
        self.network=[("Xử lý tại đầu gửi","Dữ liệu đã chuẩn bị, chưa gửi gói chính qua TCP.")] if not (i==1 and self.secure) else [("Server → Client (đã gửi)","Thử thách "+b64(self.challenge)),("Gói yêu cầu chính","Chưa gửi bằng chứng.")]
        self.add("2. "+("Hai đầu tự tạo cặp khóa X25519, chưa gửi khóa riêng." if i==2 and self.secure else "Client chuẩn bị dữ liệu theo cơ chế đã chọn."))
        self.stage=2;self.status="Đã xử lý bảo mật. Bấm truyền dữ liệu để gửi gói chính.";self.tone="neutral"
    def _wire_fields(self,packet):
        i=self.index
        if i==0:
            return [("Bản mã (Base64)",b64(packet[28:-16])),("Dữ liệu công khai kèm theo","Salt, nonce và thẻ xác thực")] if self.secure else [("Bản rõ",packet.decode())]
        if i==1:
            if not self.secure:return [("Danh tính tự khai báo",packet.decode())]
            obj=json.loads(packet)
            return [("Danh tính khai báo",obj["id"]),("Thử thách công khai",b64(self.challenge)),("Bằng chứng HMAC",obj["proof"])]
        if i==2:
            if self.secure:
                return [("Khóa công khai A",b64(packet[:32])),("Khóa công khai B",b64(self.public_seen_b)),("Bản mã kiểm chứng",b64(packet[44:-16]))]
            return [("Khóa phiên gửi trực tiếp",b64(packet[:32])),("Bản mã kiểm chứng",b64(packet[44:-16]))]
        if i==3:
            return [("Nội dung",amount_text(packet[48:])),("Dấu kiểm tra đi kèm",b64(packet[16:48]))] if self.secure else [("Nội dung",amount_text(packet))]
        return [("Số thứ tự",f"#{struct.unpack('!Q',packet[16:24])[0]}"),("Bản mã",b64(packet[36:-16])),("Gói đã xác thực AES-GCM",str(len(packet))+" byte")]
    def transmit(self,server_password):
        self.need(2)
        if self.index==2:
            if self.secure:
                # Send the server public key through the actual reverse wire.
                self.public_seen_b=self.wire.reply(self.public_b,"Khóa công khai B")
                salt=hashlib.sha256(self.public_a+self.public_seen_b).digest()
                self.ck=derive(self.private_a,self.public_seen_b,salt)
                self.packet=self.public_a+encrypt(self.ck,self.message.encode())
                self.client += [("Khóa phiên K tự tính",b64(self.ck))]
                self.add("3. Server → Client: gửi khóa công khai B; Client tự tính khóa phiên.")
            else:
                self.packet=self.ck+encrypt(self.ck,self.message.encode())
        self.relay_copy=self.wire.capture(self.packet,"Gói chính Client → Relay")
        self.outgoing=self.relay_copy
        self.network=self._wire_fields(self.relay_copy)
        self.add("3. Client → Relay: gói TCP đến thiết bị trung gian, chưa chuyển đến Server.")
        if self.index==4:
            # A replay is only meaningful after a legitimate request has already been processed.
            if not server_password:raise ValueError("Nhập khóa Server trước khi gửi yêu cầu gốc.")
            self.server_password=server_password
            received=self.wire.forward(name="Gửi yêu cầu hợp lệ lần đầu")
            accepted,reason,fields=self._check_replay(received,server_password)
            self.baseline_accepted=accepted
            reply=self.wire.response(reason)
            self.server=fields+[("Phản hồi lần đầu",reply)]
            self.add("3. Relay → Server: xử lý yêu cầu gốc; Server → Client: "+reply+".")
            self.status="Gói đầu đã được "+("chấp nhận" if accepted else "từ chối")+"; bạn có thể sao chép và phát lại."
        else:
            self.server += [("Trạng thái","Đang chờ Relay chuyển gói chính.")]
            self.status="Gói đang ở Relay. Bạn đóng vai kẻ tấn công: bấm Bắt gói."
        self.stage=3;self.tone="neutral"
    def capture(self):
        if self.stage not in (3,4):raise ValueError("Chỉ bắt gói sau bước truyền dữ liệu.")
        if self.captured:return
        self.captured=True
        self.observed=self._wire_fields(self.relay_copy)
        self.attack_result=[("Đã bắt gói",f"{len(self.relay_copy)} byte từ Relay."),("Tiếp theo","Chọn thao tác tấn công hoặc chuyển nguyên gói.")]
        self.add("4. Kẻ tấn công sao chép chính payload mà Relay đã nhận.")
        self.status="Đã bắt gói. Hãy tự nhập khóa thử hoặc chọn thao tác tấn công."
    def skip(self):
        if self.stage not in (3,4):raise ValueError("Chưa có gói để chuyển.")
        if self.replay_received is not None:raise ValueError("Gói phát lại đã được gửi; hãy để máy chủ kiểm tra.")
        self.outgoing=self.relay_copy
        self.action="none";self.attacked=False
        self.attack_result=[("Thao tác","Chuyển nguyên gói, không can thiệp.") if self.index!=4 else ("Thao tác","Không gửi lại — chỉ giữ yêu cầu gốc đã xử lý.")]
        self.stage=4
        self.add("4. Người dùng chọn không can thiệp.")
        self.status="Bấm Máy chủ kiểm tra để tiếp tục.";self.tone="neutral"
    def attack(self,guess="",changed=900000,retag=False):
        if self.stage not in (3,4) or not self.captured:raise ValueError("Hãy bắt gói trước khi tấn công.")
        i=self.index;packet=self.relay_copy
        outgoing=packet
        if i==0:
            if not self.secure:
                result=packet.decode()
                self.attack_result=[("Đọc bản rõ thành công",result)]
                self.tone="danger"
            else:
                if not guess:raise ValueError("Nhập khóa bạn muốn thử.")
                try:
                    clear=decrypt(password_key(guess,packet[:16]),packet[16:],packet[:16]).decode()
                    self.attack_result=[("Dùng khóa đã nhập giải mã thành công",clear),("Kết luận","Nếu biết đúng khóa, kẻ tấn công đọc được nội dung.")]
                    self.tone="danger"
                except (InvalidTag,UnicodeDecodeError):
                    self.attack_result=[("Thử khóa đã nhập","Thất bại — không giải mã được."),("Kết quả","Chưa đọc được bản rõ.")]
                    self.tone="success"
            self.action="read"
        elif i==1:
            if self.secure:
                if not guess:raise ValueError("Nhập khóa đoán để tạo bằng chứng giả.")
                fake_key=password_key(guess,self.salt)
                tag=mac(fake_key,b"AUTH|An|"+self.salt+self.challenge)
                outgoing=json_bytes({"id":"An","proof":b64(tag)})
                self.attack_result=[("Giả danh","An"),("Bằng chứng tự tạo bằng khóa đã nhập",b64(tag)),("Tiếp theo","Máy chủ chưa kiểm tra.")]
            else:
                outgoing=b"An";self.attack_result=[("Giả danh","An"),("Bằng chứng","Không có — chỉ tự khai báo tên.")]
            self.action="spoof";self.tone="neutral"
        elif i==2:
            if not guess:raise ValueError("Nhập khóa phiên Base64 để thử giải mã, hoặc bấm Tạo khóa thử.")
            try:
                try_key=base64.b64decode(guess.strip(),validate=True)
                if len(try_key)!=32:raise ValueError
            except Exception:raise ValueError("Khóa phiên thử phải là Base64 của 32 byte; hãy bấm Tạo khóa thử.")
            try:
                clear=decrypt(try_key,packet[32:]).decode()
                self.attack_result=[("Dùng khóa đã nhập giải mã thành công",clear),("Kết luận","Biết khóa phiên thì đọc được nội dung.")]
                self.tone="danger"
            except (InvalidTag,UnicodeDecodeError):
                self.attack_result=[("Thử khóa phiên", "Thất bại — không giải mã được."),("Kết luận","Chưa tìm được khóa phiên đúng.")]
                self.tone="success"
            self.action="read"
        elif i==3:
            if not 1<=changed<=999999999:raise ValueError("Số tiền từ 1 đến 999999999.")
            raw=request(changed)
            if self.secure:
                salt=packet[:16]
                if retag:
                    if not guess:raise ValueError("Nhập khóa thử để tạo lại dấu kiểm tra.")
                    tag=mac(password_key(guess,salt),salt+raw)
                else:tag=packet[16:48]
                outgoing=salt+tag+raw
                self.attack_result=[("Sửa nội dung",self.message+" → "+payment(changed)),("Dấu kiểm tra chuyển tiếp",b64(tag)),("Thao tác","Dùng khóa thử để tạo HMAC" if retag else "Giữ nguyên HMAC gốc")]
            else:
                outgoing=raw;self.attack_result=[("Sửa nội dung",self.message+" → "+payment(changed)),("Dấu kiểm tra","Không có.")]
            self.action="modify";self.tone="neutral"
        else:
            if self.replay_received is not None:raise ValueError("Gói phát lại đã được gửi; hãy để máy chủ kiểm tra.")
            outgoing=packet
            self.replay_received=self.wire.forward(outgoing,name="Relay phát lại nguyên gói #1")
            assert self.replay_received==self.relay_copy
            self.add("4. Relay → Server: gửi lại chính xác gói #1, Client không gửi lần mới.")
            self.attack_result=[("Sao chép và gửi lại","Giữ nguyên toàn bộ "+str(len(packet))+" byte."),("Số thứ tự","#1 (đã gửi lần đầu)"),("Người gửi","Client không tạo yêu cầu mới.")]
            self.action="replay";self.tone="neutral"
        self.outgoing=outgoing;self.attacked=True;self.stage=4
        self.add("4. Thao tác tại Relay: "+{"read":"thử đọc dữ liệu đã bắt","spoof":"giả danh, thay gói xác thực","modify":"sửa nội dung trước khi chuyển tiếp","replay":"chọn phát lại nguyên gói"}[self.action]+".")
        self.status="Đã thực hiện thao tác. Bấm Máy chủ kiểm tra để xem quyết định."
    def _check_replay(self,packet,server_password):
        salt=packet[:16];seq=struct.unpack("!Q",packet[16:24])[0]
        fields=[("Số thứ tự thực nhận",f"#{seq}")]
        try:
            sk=password_key(server_password,salt)
            raw=decrypt(sk,packet[24:],packet[:24])
            amount=parse_amount(raw)
        except (InvalidTag,ValueError):
            fields += [("Kiểm tra thẻ","TỪ CHỐI — khóa sai hoặc gói bị sửa.")]
            return False,"REJECTED: INVALID TAG",fields+[("Tổng xử lý",f"{self.count} lần · {money(self.total)}")]
        duplicate=seq in self.seen
        allow=not(self.secure and duplicate)
        fields += [("Thẻ AES-GCM","Hợp lệ"),("Đã thấy số thứ tự",f"#{seq} đã có" if duplicate else "Chưa có"),("Kiểm tra chống phát lại",("TỪ CHỐI — gói trùng" if duplicate else "Số mới") if self.secure else "Tắt kiểm tra trùng")]
        if allow:
            self.seen.add(seq);self.count+=1;self.total+=amount
        fields.insert(0,("Tổng xử lý giả lập",f"{self.count} lần · {money(self.total)}"))
        return allow,"ACCEPTED" if allow else "REJECTED: REPLAY",fields
    def verify(self,server_password):
        self.need(4)
        i=self.index
        if i!=2 and (self.secure or i==4) and not server_password:
            raise ValueError("Hãy nhập khóa của máy chủ trước khi kiểm tra.")
        if i==4 and self.action=="none":
            self.accepted=bool(self.baseline_accepted);self.response="NO REPLAY"
            self.server += [("Kiểm tra","Không có gói phát lại để xử lý.")]
        else:
            if i==4 and self.replay_received is not None:
                received=self.replay_received
                self.add("5. Server kiểm tra gói phát lại đã nhận ở bước 4.")
            else:
                received=self.wire.forward(self.outgoing,name="Gói chuyển tiếp sau thao tác")
                self.add("5. Relay → Server: chuyển đúng các byte sau thao tác của bạn.")
            self.network=self._wire_fields(received)
            self.server=[]
            if i==0:
                try:
                    if self.secure:
                        sk=password_key(server_password,received[:16]);self.sk=sk
                        self.server=[("Khóa nhận diện dẫn xuất tại Server",short_key(sk))]
                        plain=decrypt(sk,received[16:],received[:16]).decode()
                    else:plain=received.decode()
                    self.accepted=True;self.server += [("Nội dung máy chủ đọc được",plain),("Kiểm tra","Giải mã thành công" if self.secure else "Đọc trực tiếp bản rõ")]
                except (InvalidTag,UnicodeDecodeError):
                    self.accepted=False;self.server += [("Kiểm tra","TỪ CHỐI — khóa không đúng hoặc thẻ sai.")]
            elif i==1:
                if self.secure:
                    obj=json.loads(received);got=base64.b64decode(obj["proof"])
                    sk=password_key(server_password,self.salt)
                    expected=mac(sk,b"AUTH|"+obj["id"].encode()+b"|"+self.salt+self.challenge)
                    self.actual_tag=got;self.expected_tag=expected
                    self.accepted=obj["id"]=="An" and hmac.compare_digest(got,expected)
                    self.server=[("Danh tính khai báo",obj["id"]),("So sánh","GIỐNG NHAU" if self.accepted else "KHÁC NHAU"),("Bằng chứng nhận được",b64(got)),("Bằng chứng Server tự tính",b64(expected))]
                else:
                    self.accepted=received==b"An";self.server=[("Tên tự khai báo",received.decode()),("Kiểm tra","Không có bằng chứng danh tính.")]
                self.server += [("Quyết định","Cho phép kết nối" if self.accepted else "TỪ CHỐI giả mạo hoặc khóa sai")]
            elif i==2:
                if self.secure:
                    got_public=received[:32]
                    salt=hashlib.sha256(got_public+self.public_b).digest()
                    sk=derive(self.private_b,got_public,salt)
                else:sk=received[:32]
                self.sk=sk
                self.server=[("Khóa phiên K "+("tự tính" if self.secure else "nhận trực tiếp"),b64(sk)),("Đối chiếu để học","GIỐNG NHAU" if hmac.compare_digest(self.ck,sk) else "KHÁC NHAU")]
                try:
                    clear=decrypt(sk,received[32:]).decode()
                    self.accepted=True;self.server += [("Giải mã kiểm chứng",clear)]
                except InvalidTag:
                    self.accepted=False;self.server += [("Kiểm tra","TỪ CHỐI — không giải mã được.")]
            elif i==3:
                if self.secure:
                    salt,got,raw=received[:16],received[16:48],received[48:]
                    sk=password_key(server_password,salt)
                    computed=mac(sk,salt+raw)
                    self.actual_tag=got;self.expected_tag=computed
                    self.accepted=hmac.compare_digest(got,computed)
                    self.server=[("Nội dung nhận được",amount_text(raw)),("So sánh","GIỐNG NHAU" if self.accepted else "KHÁC NHAU"),("HMAC nhận được",b64(got)),("HMAC tính lại",b64(computed))]
                else:
                    self.accepted=True;self.server=[("Nội dung nhận được",amount_text(received)),("Kiểm tra","Không có dấu kiểm tra.")]
                self.server += [("Quyết định","Chấp nhận dữ liệu" if self.accepted else "TỪ CHỐI — không toàn vẹn")]
            else:
                self.accepted,self.response,self.server=self._check_replay(received,self.server_password)
            if i!=4:self.response="ACCEPTED" if self.accepted else "REJECTED"
        self.stage=5;self.status="Máy chủ đã kiểm tra. Bấm Gửi phản hồi để trả kết quả về Client."
        self.tone="success" if self.accepted else "danger"
        self.add("5. Server đã kiểm tra: "+str(self.response)+". Chưa gửi phản hồi cuối.")
    def respond(self):
        self.need(5)
        reply=self.wire.response(self.response)
        translations={"ACCEPTED":"CHẤP NHẬN (ACCEPTED)","REJECTED":"TỪ CHỐI (REJECTED)","REJECTED: REPLAY":"TỪ CHỐI gói trùng (REPLAY)","REJECTED: INVALID TAG":"TỪ CHỐI thẻ sai","NO REPLAY":"Không có yêu cầu phát lại"}
        msg=translations.get(reply,reply)
        self.client.insert(0,("Phản hồi Server → Client",msg))
        self.server.insert(0,("Phản hồi đã gửi",msg))
        self.network += [("Server → Client",reply)]
        if self.captured:self.attack_result.insert(0,("Phản hồi quan sát được",msg))
        self.add("6. Server → Relay → Client: "+reply+" (payload phản hồi TCP).")
        self.stage=6
        self.status="Hoàn thành 6 bước — "+msg
        # For deliberate attacks, acceptance of tampered/spoofed/replayed input is a security failure.
        if self.attacked and self.action in ("spoof","modify","replay"):
            self.tone="danger" if self.accepted else "success"
        elif self.action=="read":
            read_ok=any("giải mã thành công" in k or "Đọc bản rõ thành công" in k for k,v in self.attack_result)
            self.status+=" · "+("Kẻ tấn công đã đọc được nội dung" if read_ok else "Kẻ tấn công chưa đọc được nội dung")
            self.tone="danger" if read_ok or not self.accepted else "success"
        else:self.tone="success" if self.accepted else "danger"
    def detail(self):
        lines=["NHẬT KÝ TRUYỀN THÔNG • TCP LOCALHOST"]
        if self.wire:
            ports=self.wire.ports
            lines += ["Client → Relay :"+str(ports[0])+" | Relay → Server :"+str(ports[1]),"Wireshark macOS (lo0): tcp.len > 0 && ("+" || ".join("tcp.port == "+str(p) for p in ports)+")",""]
        lines+=self.timeline+["","Payload TCP thật (Base64 + HEX)"]
        if self.wire:
            for i,e in enumerate(self.wire.events,1):
                lines.extend([f"{i:02d}. {e.direction} · {e.name} · {len(e.data)} byte","Base64: "+b64(e.data),"HEX: "+e.data.hex(" ").upper(),""])
        return "\n".join(lines)

# ---------- GUI ----------
BG = "#F3F6FA"
INK = "#1D3347"
MUTED = "#506578"
NAVY = "#123B59"
BLUE = "#245ABD"
GREEN = "#187248"
RED = "#B72B34"
AMBER = "#946018"
WHITE = "#FFFFFF"
PALETTE = {
    "client": ("#E6F0FF","#98BDF4", BLUE),
    "wire": ("#EDF6FC","#96C6E0","#17678B"),
    "server": ("#E9FAEF","#98DAB1", GREEN),
    "attack": ("#FDEDEE","#F4A8AD", RED),
}
def label(parent, text, size=12, color=INK, bg=WHITE, bold=False, **extra):
    return tk.Label(parent,text=text,font=("Arial",size,"bold" if bold else "normal"),fg=color,bg=bg,**extra)
class Button(tk.Label):
    def __init__(self, parent, text, command, color=NAVY, bg=WHITE, border="#D5E0EC", **kw):
        super().__init__(parent,text=text,font=("Arial",11,"bold"),fg=color,bg=bg,padx=12,pady=6,highlightthickness=1,highlightbackground=border,cursor="hand2",takefocus=1,**kw)
        self.command=command; self.enabled=True
        self.bind("<Button-1>", self.click);self.bind("<Return>", self.click);self.bind("<space>",self.click)
    def click(self,event=None):
        if self.enabled:self.command()
    def active(self, selected):
        self.configure(bg=NAVY if selected else WHITE,fg=WHITE if selected else NAVY,highlightbackground=NAVY if selected else "#D5E0EC")
    def enable(self, enabled):
        self.enabled=enabled;self.configure(cursor="hand2" if enabled else "arrow",fg=self.cget("fg") if enabled else "#8293A3")
    def style(self, enabled, color, bg, border):
        self.enabled=enabled
        self.configure(fg=color if enabled else "#8A99A5",bg=bg if enabled else "#F1F3F5",highlightbackground=border if enabled else "#DFE5EB",cursor="hand2" if enabled else "arrow")

class Card(tk.Frame):
    def __init__(self,parent,title,kind,subtitle,lines=15):
        surface,border,accent=PALETTE[kind]
        super().__init__(parent,bg=surface,highlightthickness=2,highlightbackground=border,padx=12,pady=10)
        self.kind=kind;self.accent=accent
        label(self,title,17,accent,surface,True,anchor="w").pack(fill="x")
        label(self,subtitle,10,MUTED,surface,anchor="w").pack(fill="x",pady=(2,8))
        body=tk.Frame(self,bg=surface);body.pack(fill="both",expand=True)
        self.text=tk.Text(body,height=lines,width=17,wrap="word",font=("Arial",12),bg=surface,fg=INK,borderwidth=0,highlightthickness=0,padx=0,pady=2,cursor="arrow")
        sb=tk.Scrollbar(body,command=self.text.yview,orient="vertical");sb.pack(side="right",fill="y")
        self.text.configure(yscrollcommand=sb.set);self.text.pack(fill="both",expand=True,side="left")
        self.text.tag_configure("heading",font=("Arial",10,"bold"),foreground=MUTED,spacing1=1,spacing3=0)
        self.text.tag_configure("data",font=("Arial",12,"bold"),foreground=accent,spacing3=3)
        self.text.tag_configure("normal",font=("Arial",11),foreground=INK,spacing3=4)
        self.text.tag_configure("code",font=("Courier",10,"bold"),foreground=accent,spacing3=3)
        self.text.tag_configure("danger",font=("Arial",12,"bold"),foreground=RED,spacing3=3)
        self.text.tag_configure("success",font=("Arial",12,"bold"),foreground=GREEN,spacing3=3)
        self.text.configure(state="disabled")
    def set(self, fields):
        self.text.configure(state="normal")
        self.text.delete("1.0","end")
        for key,val in fields:
            self.text.insert("end",key+"\n", "heading")
            # Compact wrap for Base64, comfortable text for the human-readable descriptions.
            compact = len(val)>=16 and " " not in val and all(c.isascii() for c in val)
            style="code" if compact else "data" if len(val)<=70 else "normal"
            if any(v in val for v in ("KHÁC NHAU","TỪ CHỐI","Thất bại","Không hợp lệ")):style="danger"
            elif any(v in val for v in ("GIỐNG NHAU","Giống nhau","Hợp lệ —","thành công")):style="success"
            self.text.insert("end",val+"\n",style)
        self.text.configure(state="disabled");self.text.yview_moveto(0)


class App:
    def __init__(self,root):
        self.root=root;self.index=0;self.secure=True;self.exp=None
        self.attack_window=None;self.pop_observed=None;self.pop_result=None
        root.title("Mini VPN Visual Lab 4 — thực nghiệm từng bước")
        root.configure(bg=BG)
        sw,sh=root.winfo_screenwidth(),root.winfo_screenheight()
        root.geometry(f"{min(1380,sw-28)}x{min(900,sh-55)}")
        root.minsize(min(940,sw-28),min(650,sh-55))
        root.protocol("WM_DELETE_WINDOW",self.close)
        self.client_key=tk.StringVar(value=DEMO_KEY);self.server_key=tk.StringVar(value=DEMO_KEY)
        self.message=tk.StringVar(value=MESSAGE);self.amount=tk.StringVar(value=str(ORIGINAL))
        self.guess=tk.StringVar(value="SaiKhoa");self.changed=tk.StringVar(value="900000");self.retag=tk.BooleanVar(value=False)
        self.build();self.select(0)
    def entry(self,parent,var,name,width=18):
        f=tk.Frame(parent,bg=parent.cget("bg"));f.pack(fill="x",pady=(0,3))
        label(f,name,10,MUTED,f.cget("bg"),True,anchor="w").pack(fill="x")
        e=tk.Entry(f,textvariable=var,font=("Arial",12),width=width,bg=WHITE,fg=INK,insertbackground=INK,disabledforeground=INK,disabledbackground="#EEF2F6")
        e.pack(fill="x");return f,e
    def build(self):
        top=tk.Frame(self.root,bg=NAVY,padx=16,pady=7);top.pack(fill="x")
        label(top,"Mini VPN Visual Lab",19,WHITE,NAVY,True).pack(side="left")
        label(top,"5 cơ chế bảo mật  ·  Thực nghiệm 6 bước",11,"#D9E9F8",NAVY).pack(side="right")
        nav=tk.Frame(self.root,bg=BG,padx=12,pady=5);nav.pack(fill="x")
        self.tabs=[]
        for i,name in enumerate(NAMES):
            b=Button(nav,f"{i+1}. {name}",lambda n=i:self.select(n))
            b.pack(side="left",fill="x",expand=True,padx=2);self.tabs.append(b)
        bar=tk.Frame(self.root,bg=BG,padx=14,pady=2);bar.pack(fill="x")
        self.mode_buttons=[Button(bar,"",lambda:self.set_mode(False)),Button(bar,"",lambda:self.set_mode(True))]
        for b in self.mode_buttons:b.pack(side="left",padx=(0,5))
        self.next_btn=Button(bar,"",self.next,WHITE,BLUE,BLUE);self.next_btn.pack(side="right",padx=(5,0))
        self.reset_btn=Button(bar,"Làm mới",self.reset);self.reset_btn.pack(side="right",padx=(5,0))
        self.details_btn=Button(bar,"Nhật ký / HEX",self.details);self.details_btn.pack(side="right")
        stepbar=tk.Frame(self.root,bg=BG,padx=14,pady=5);stepbar.pack(fill="x")
        self.step_labels=[]
        for i,title in enumerate(STEPS):
            box=label(stepbar,f"{i+1}. {title}",11,NAVY,WHITE,True,padx=5,pady=7,relief="flat")
            box.pack(side="left",fill="x",expand=True,padx=2);self.step_labels.append(box)
        self.banner=label(self.root,"",12,NAVY,"#DDEAF5",True,anchor="w",padx=12,pady=7,justify="left")
        self.banner.pack(fill="x",padx=16,pady=(0,6))
        viewport=tk.Frame(self.root,bg=BG);viewport.pack(fill="both",expand=True,padx=16)
        self.canvas=tk.Canvas(viewport,bg=BG,highlightthickness=0)
        sc=tk.Scrollbar(viewport,orient="vertical",command=self.canvas.yview);sc.pack(side="right",fill="y")
        self.canvas.pack(fill="both",expand=True,side="left");self.canvas.configure(yscrollcommand=sc.set)
        self.diagram=tk.Frame(self.canvas,bg=BG)
        self.window=self.canvas.create_window((0,0),window=self.diagram,anchor="nw")
        self.diagram.bind("<Configure>",lambda e:self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>",lambda e:(self.canvas.itemconfigure(self.window,width=e.width),self.banner.configure(wraplength=max(500,e.width-24))))
        for c in (0,2,4):self.diagram.grid_columnconfigure(c,weight=1,uniform="card",minsize=220)
        for c in (1,3):self.diagram.grid_columnconfigure(c,minsize=36)
        self.client=Card(self.diagram,"NGƯỜI GỬI","client","Client · nhập nội dung và khóa",8)
        self.wire=Card(self.diagram,"DỮ LIỆU TRÊN MẠNG","wire","Gói thật trên TCP, Base64 cho byte nhị phân",10)
        self.server=Card(self.diagram,"MÁY CHỦ NHẬN","server","Server · nhập khóa để kiểm tra",8)
        for c,card in zip((0,2,4),(self.client,self.wire,self.server)):card.grid(row=0,column=c,sticky="nsew")
        # Input controls above the read-only endpoint results, not inside the attacker view.
        cf=tk.Frame(self.client,bg=PALETTE["client"][0]);cf.pack(fill="x",before=self.client.pack_slaves()[-1],pady=(0,5))
        self.msg_frame,self.msg_entry=self.entry(cf,self.message,"Nội dung muốn gửi")
        self.amount_frame,self.amount_entry=self.entry(cf,self.amount,"Số tiền yêu cầu (đ)")
        self.ck_frame,self.ck_entry=self.entry(cf,self.client_key,"Khóa bí mật Client (mẫu)")
        sf=tk.Frame(self.server,bg=PALETTE["server"][0]);sf.pack(fill="x",before=self.server.pack_slaves()[-1],pady=(0,5))
        self.sk_frame,self.sk_entry=self.entry(sf,self.server_key,"Khóa bí mật Server (mẫu)")
        for c in (1,3):
            a=tk.Canvas(self.diagram,width=36,height=68,bg=BG,highlightthickness=0);a.grid(row=0,column=c,sticky="ew")
            a.create_line(2,24,34,24,fill=BLUE,dash=(5,4),width=2,arrow="last")
            a.create_line(34,44,2,44,fill=GREEN,dash=(5,4),width=2,arrow="last")
        down=tk.Canvas(self.diagram,width=240,height=32,bg=BG,highlightthickness=0);down.grid(row=1,column=2)
        down.create_line(120,0,120,30,fill=RED,dash=(4,3),width=2,arrow="last")
        down.create_text(131,15,text="Bắt gói tin",fill=RED,font=("Arial",10,"bold"),anchor="w")
        holder=tk.Frame(self.diagram,bg=BG);holder.grid(row=2,column=0,columnspan=5,sticky="ew")
        holder.columnconfigure(0,weight=1);holder.columnconfigure(1,weight=7);holder.columnconfigure(2,weight=1)
        self.attack_frame=tk.Frame(holder,bg=PALETTE["attack"][0],highlightthickness=2,highlightbackground=PALETTE["attack"][1],padx=10,pady=6)
        self.attack_frame.grid(row=0,column=1,sticky="nsew")
        row=tk.Frame(self.attack_frame,bg=PALETTE["attack"][0]);row.pack(fill="x")
        label(row,"KẺ TẤN CÔNG — BẠN ĐÓNG VAI NÀY",15,RED,row.cget("bg"),True).pack(side="left")
        Button(row,"Mở góc nhìn riêng",self.pop,RED,WHITE,"#F4A8AD").pack(side="right")
        self.attacker,self.attack_result,self.attack_ui=self.attack_parts(self.attack_frame,5)
        self.footer=label(self.diagram,"",10,MUTED,BG,anchor="w",justify="left",pady=7,wraplength=1000)
        self.footer.grid(row=3,column=0,columnspan=5,sticky="ew")
        self.diagram.bind("<Configure>",lambda e:self.footer.configure(wraplength=max(400,e.width-10)),add="+")
        self.root.bind_all("<MouseWheel>",self.wheel);self.root.bind_all("<Button-4>",self.wheel);self.root.bind_all("<Button-5>",self.wheel)
    def attack_parts(self,parent,lines):
        surface=PALETTE["attack"][0]
        split=tk.Frame(parent,bg=surface);split.pack(fill="both",expand=True,pady=(3,0))
        split.columnconfigure(0,weight=1,uniform="attack");split.columnconfigure(1,weight=1,uniform="attack")
        observed=Card(split,"GÓI TIN BẮT ĐƯỢC","attack","",lines)
        result=Card(split,"THAO TÁC / KẾT QUẢ","attack","",lines)
        for i,card in enumerate((observed,result)):
            card.configure(highlightthickness=0,padx=4,pady=0)
            kids=card.pack_slaves();kids[0].configure(font=("Arial",11,"bold"));kids[1].pack_forget()
            card.grid(row=0,column=i,sticky="nsew")
        # Each window has its own controls but shares attack inputs and the same experiment.
        bar=tk.Frame(parent,bg=surface);bar.pack(fill="x",pady=(5,0))
        inputbar=tk.Frame(parent,bg=surface);inputbar.pack(fill="x",before=bar)
        guessf=tk.Frame(inputbar,bg=surface);guessf.pack(side="left",fill="x",expand=True)
        gl=label(guessf,"Khóa thử:",10,RED,surface,True);gl.pack(side="left")
        ge=tk.Entry(guessf,textvariable=self.guess,font=("Arial",11),width=21);ge.pack(side="left",fill="x",expand=True,padx=4)
        gen=Button(guessf,"Tạo khóa thử",self.guess_key);gen.pack(side="left",padx=3)
        steal=Button(guessf,"Dùng khóa bắt được",self.use_captured_key);steal.pack(side="left")
        changef=tk.Frame(inputbar,bg=surface);changef.pack(side="left",padx=(4,0))
        label(changef,"Sửa số tiền:",10,RED,surface).pack(side="left")
        ce=tk.Entry(changef,textvariable=self.changed,width=9,font=("Arial",11));ce.pack(side="left",padx=4)
        retag=tk.Checkbutton(changef,text="Tạo HMAC mới bằng khóa thử",variable=self.retag,bg=surface,fg=RED,font=("Arial",10),activebackground=surface,command=self.render);retag.pack(side="left")
        capture=Button(bar,"Bắt gói",self.capture,WHITE,RED,RED);capture.pack(side="left")
        attack=Button(bar,"",self.attack,WHITE,RED,RED);attack.pack(side="left",padx=5)
        skip=Button(bar,"",self.skip);skip.pack(side="right")
        return observed,result,{"guessf":guessf,"gl":gl,"ge":ge,"gen":gen,"steal":steal,"changef":changef,"ce":ce,"retag":retag,"capture":capture,"attack":attack,"skip":skip}
    def wheel(self,e):
        if isinstance(e.widget,tk.Text):return
        n=-1 if getattr(e,"num",0)==4 else 1 if getattr(e,"num",0)==5 else -1 if e.delta>0 else 1
        self.canvas.yview_scroll(n*2,"units")
    def close(self):
        if self.exp:self.exp.close()
        self.root.destroy()
    def reset(self):
        if self.exp:self.exp.close()
        self.exp=Experiment(self.index,self.secure)
        self.guess.set("SaiKhoa" if self.index!=2 else "")
        self.retag.set(False);self.render();self.canvas.yview_moveto(0)
    def select(self,i):
        self.index=i;self.secure=True;self.reset()
        for j,b in enumerate(self.tabs):b.active(j==i)
        self.footer.configure(text=EXPLAIN[i]+("  •  X25519 cơ bản chưa xác thực đối tác." if i==2 else ""))
    def set_mode(self,secure):
        if self.secure!=secure:self.secure=secure;self.reset()
    def safe(self,fn):
        try:fn()
        except Exception as e:messagebox.showerror("Không thể thực hiện",str(e))
        self.render()
    def next(self):
        e=self.exp
        def act():
            if e.stage==0:e.connect()
            elif e.stage==1:e.prepare(self.message.get(),self.client_key.get(),int(self.amount.get()) if self.index in (3,4) else ORIGINAL)
            elif e.stage==2:
                if self.index==4 and not self.server_key.get():raise ValueError("Nhập khóa máy chủ trước khi truyền yêu cầu gốc.")
                e.transmit(self.server_key.get())
            elif e.stage==4:e.verify(self.server_key.get())
            elif e.stage==5:e.respond()
            elif e.stage==6:self.reset()
        self.safe(act)
        if e.stage==3 and self.attack_frame.winfo_height()>0:
            self.root.update_idletasks()
            if self.canvas.winfo_height()<self.diagram.winfo_height():
                # Scroll to the attack panel on small displays, where the user needs to act.
                self.canvas.yview_moveto(1)
    def capture(self):self.safe(self.exp.capture)
    def attack(self):
        def act():
            changed=int(self.changed.get()) if self.index==3 else 900000
            self.exp.attack(self.guess.get(),changed,self.retag.get() and self.secure)
        self.safe(act)
    def skip(self):self.safe(self.exp.skip)
    def guess_key(self):self.guess.set(b64(fresh_key()))
    def use_captured_key(self):
        if self.index==2 and not self.secure and self.exp.captured:
            self.guess.set(b64(self.exp.relay_copy[:32]))
    def display_frame(self,frame,show):
        if show:
            if not frame.winfo_manager():frame.pack(fill="x",pady=(0,3))
        else:frame.pack_forget()
    def update_attack_ui(self,ui):
        e=self.exp;i=self.index
        active=e.stage in (3,4);ready=active and e.captured
        if i==4 and e.replay_received is not None:active=False;ready=False
        guess_needed=i==2 or self.secure and (i in (0,1) or i==3 and self.retag.get())
        self.display_frame(ui["guessf"],guess_needed)
        self.display_frame(ui["changef"],i==3)
        # Both fields are arranged side-by-side when feasible, and only relevant ones are visible.
        if guess_needed:ui["guessf"].pack_configure(side="top" if i==3 else "left",fill="x",expand=True)
        if i==3:ui["changef"].pack_configure(side="top",fill="x")
        if i==2:
            if not ui["gen"].winfo_manager():ui["gen"].pack(side="left",padx=3)
            if not self.secure:
                if not ui["steal"].winfo_manager():ui["steal"].pack(side="left")
            else:ui["steal"].pack_forget()
            ui["gl"].configure(text="Khóa phiên thử (Base64):")
        else:
            ui["gen"].pack_forget();ui["steal"].pack_forget();ui["gl"].configure(text="Khóa thử:")
        if self.secure and i==3:
            if not ui["retag"].winfo_manager():ui["retag"].pack(side="left")
        else:ui["retag"].pack_forget()
        ui["ge"].configure(state="normal" if ready else "disabled")
        ui["ce"].configure(state="normal" if ready else "disabled")
        ui["gen"].style(ready,NAVY,WHITE,"#D5E0EC");ui["steal"].style(ready,NAVY,WHITE,"#D5E0EC")
        ui["retag"].configure(state="normal" if ready else "disabled")
        ui["capture"].style(active and not e.captured,WHITE,RED,RED)
        names=["Thử giải mã" if self.secure else "Đọc bản rõ","Giả mạo An","Thử giải mã","Sửa dữ liệu","Gửi lại gói"]
        ui["attack"].configure(text=names[i]);ui["attack"].style(ready,WHITE,RED,RED)
        ui["skip"].configure(text="Không phát lại" if i==4 else "Không tấn công · chuyển nguyên gói")
        ui["skip"].style(active,NAVY,WHITE,"#D5E0EC")
    def render(self):
        e=self.exp;i=self.index;stage=e.stage
        for j,b in enumerate(self.mode_buttons):
            b.configure(text=MODES[i][j]);b.active(j==int(self.secure))
        for j,lab in enumerate(self.step_labels):
            text=("✓ " if j<stage else "")+f"{j+1}. "+STEPS[j]
            active=(j==stage and stage<6)
            # Stage 3 is the pause where the attacker actively interacts; stage 4 means action completed.
            bg="#DBEAFB" if active else "#DDF2E5" if j<stage else WHITE
            fg=BLUE if active else GREEN if j<stage else MUTED
            lab.configure(text=text,bg=bg,fg=fg)
        next_titles=["1. Thiết lập kết nối","2. Xử lý bảo mật","3. Truyền dữ liệu","4. Chọn thao tác bên dưới","5. Máy chủ kiểm tra","6. Gửi phản hồi","Thực nghiệm lại"]
        self.next_btn.configure(text=next_titles[stage])
        self.next_btn.style(stage!=3,WHITE,BLUE,BLUE)
        self.details_btn.style(stage>=1,NAVY,WHITE,"#D5E0EC")
        self.display_frame(self.msg_frame,i in (0,2))
        self.display_frame(self.amount_frame,i in (3,4))
        keys=i==4 or self.secure and i in (0,1,3)
        self.display_frame(self.ck_frame,keys);self.display_frame(self.sk_frame,keys)
        for ent in (self.ck_entry,self.msg_entry,self.amount_entry):ent.configure(state="normal" if stage<=1 else "disabled")
        self.sk_entry.configure(state="normal" if (stage<=2 if i==4 else stage<=4) else "disabled")
        if stage==0:
            self.client.set([("Bắt đầu","Bấm Thiết lập kết nối trước."),("Chế độ",MODES[i][int(self.secure)])])
            self.wire.set([("Chưa có kết nối","Đợi mở hai nhánh TCP localhost.")])
            self.server.set([("Trạng thái","Chưa lắng nghe / chưa kết nối.")])
        else:
            self.client.set(e.client);self.wire.set(e.network);self.server.set(e.server)
        observed=e.observed if e.captured else [("Chưa bắt gói","Bấm Bắt gói sau khi Client truyền dữ liệu.")]
        result=e.attack_result or [("Đang chờ","Tự chọn thao tác tấn công ở bước 4.")]
        self.attacker.set(observed);self.attack_result.set(result);self.update_attack_ui(self.attack_ui)
        if self.pop_observed is not None:
            self.pop_observed.set(observed);self.pop_result.set(result);self.update_attack_ui(self.pop_ui)
        bg,fg={"neutral":("#E0EAF4",NAVY),"success":("#D9F4E3",GREEN),"danger":("#FCE1E4",RED)}[e.tone]
        self.banner.configure(text=e.status,bg=bg,fg=fg)
    def pop(self):
        if self.attack_window is not None:
            self.attack_window.deiconify();self.attack_window.lift();return
        w=tk.Toplevel(self.root);w.title("Mini VPN — góc nhìn riêng của kẻ tấn công");w.geometry("850x450");w.configure(bg=PALETTE["attack"][0])
        self.attack_window=w
        label(w,"KẺ TẤN CÔNG",18,RED,PALETTE["attack"][0],True).pack(pady=8)
        parent=tk.Frame(w,bg=PALETTE["attack"][0],padx=12,pady=10);parent.pack(fill="both",expand=True)
        self.pop_observed,self.pop_result,self.pop_ui=self.attack_parts(parent,10)
        def close():
            w.destroy();self.attack_window=None;self.pop_observed=None;self.pop_result=None
        w.protocol("WM_DELETE_WINDOW",close);self.render()
    def details(self):
        if not self.exp.wire:return
        w=tk.Toplevel(self.root);w.title("Nhật ký giao tiếp và payload thực nghiệm");w.geometry("880x560")
        t=tk.Text(w,wrap="word",font=("Courier",11),padx=10,pady=10)
        sc=tk.Scrollbar(w,command=t.yview);sc.pack(side="right",fill="y");t.pack(side="left",fill="both",expand=True);t.configure(yscrollcommand=sc.set)
        t.insert("1.0",self.exp.detail());t.configure(state="disabled")

def run_case(i,secure,attack=True,client=DEMO_KEY,server=DEMO_KEY,guess="SaiKhoa",retag=False):
    e=Experiment(i,secure)
    try:
        e.connect();assert e.stage==1
        e.prepare(MESSAGE,client);assert e.stage==2
        e.transmit(server);assert e.stage==3 and not e.captured
        assert e.relay_copy is not None
        if i!=4:assert not any(x.direction=="Relay → Server" for x in e.wire.events)
        e.capture();assert e.captured
        if attack:
            if i==2:guess=b64(e.relay_copy[:32]) if not secure else b64(fresh_key())
            e.attack(guess,900000,retag)
        else:e.skip()
        assert e.stage==4
        before_response_count=sum(x.name=="Phản hồi máy chủ" for x in e.wire.events)
        e.verify(server);assert e.stage==5
        assert sum(x.name=="Phản hồi máy chủ" for x in e.wire.events)==before_response_count
        e.respond();assert e.stage==6
        assert sum(x.name=="Phản hồi máy chủ" for x in e.wire.events)==before_response_count+1
        return e
    except BaseException:
        e.close();raise
def self_test():
    for secure in (False,True):
        for i in range(5):
            e=run_case(i,secure)
            try:
                if i==0:
                    assert e.accepted
                    assert ("Thất bại" in str(e.attack_result))==secure
                elif i==1:
                    assert e.accepted is (not secure)
                elif i==2:
                    assert e.accepted and e.ck==e.sk
                    assert ("Thất bại" in str(e.attack_result))==secure
                elif i==3:
                    assert e.accepted is (not secure)
                    if secure:assert e.actual_tag!=e.expected_tag
                else:
                    assert e.accepted is (not secure)
                    assert e.count==(1 if secure else 2)
                print(f"{NAMES[i]} · {MODES[i][int(secure)]}: 6 bước OK")
            finally:e.close()
    for i in (0,1,3):
        e=run_case(i,True,attack=False,server="SaiKhoa")
        try:assert not e.accepted
        finally:e.close()
        e=run_case(i,True,attack=False)
        try:assert e.accepted
        finally:e.close()
    e=run_case(0,True,guess=DEMO_KEY)
    try:assert "giải mã thành công" in str(e.attack_result)
    finally:e.close()
    e=run_case(1,True,guess=DEMO_KEY)
    try:assert e.accepted
    finally:e.close()
    e=run_case(3,True,guess=DEMO_KEY,retag=True)
    try:assert e.accepted and e.actual_tag==e.expected_tag
    finally:e.close()
    print("10/10 kịch bản chính + khóa đúng/sai, gói nguyên vẹn, HMAC giả với khóa lộ: OK.")
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true",help="Kiểm thử 6 bước TCP + mật mã, không mở GUI")
    args=parser.parse_args()
    if args.self_test:self_test();return
    root=tk.Tk();App(root);root.mainloop()
if __name__=="__main__":main()
