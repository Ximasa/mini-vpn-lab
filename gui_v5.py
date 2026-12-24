#!/usr/bin/env python3
"""Mini VPN Security Lab v5 — Client, Server và Attacker độc lập.
Python >= 3.10, Tkinter, cryptography.
python gui_v5.py | python gui_v5.py --self-test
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
from tkinter import messagebox, ttk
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
    def __init__(self,port=0):
        self.stack=ExitStack()
        self.events=[];self.pending=None;self.connected=False
        try:
            self.server_listener=self._listen(port)
            self.relay_listener=self._listen(0)
            self.ports=(self.relay_listener.getsockname()[1],self.server_listener.getsockname()[1])
        except BaseException:
            self.close();raise
    def _listen(self,port):
        listener=self.stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_STREAM))
        listener.settimeout(2);listener.bind((HOST,port));listener.listen(1)
        return listener
    def connect(self):
        if self.connected:return
        self.client=self.stack.enter_context(socket.create_connection((HOST,self.ports[0]),timeout=2))
        self.relay_in,_=self.relay_listener.accept();self.stack.enter_context(self.relay_in);self.relay_in.settimeout(2)
        self.relay_out=self.stack.enter_context(socket.create_connection((HOST,self.ports[1]),timeout=2))
        self.server,_=self.server_listener.accept();self.stack.enter_context(self.server);self.server.settimeout(2)
        self.connected=True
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
        self.count=0;self.total=0;self.seen=set();self.seq=1;self.baseline_accepted=None;self.replay_received=None;self.baseline_received=None;self.delivered=None;self.expected_identity="An"
        self.status="Chưa kết nối";self.tone="neutral";self.response=None;self.server_password=None
    def need(self,stage):
        if self.stage!=stage:raise ValueError("Hãy thực hiện đúng thứ tự các bước.")
    def add(self,text):
        self.timeline.append(text)
    def close(self):
        if self.wire:self.wire.close();self.wire=None
    def listen(self,port=0):
        self.need(0)
        if self.wire:raise ValueError("Server đã lắng nghe.")
        self.wire=Wire(port)
        self.server=[("Lắng nghe",f"{HOST}:{self.wire.ports[1]}")]
        self.add("Server lắng nghe TCP tại "+str(self.wire.ports[1]))
    def connect(self):
        self.need(0)
        if self.wire is None:self.listen(0)
        self.wire.connect()
        p_relay,p_server=self.wire.ports
        self.client=[("TCP đã kết nối",f"127.0.0.1:{self.wire.client.getsockname()[1]}"),("Đích thực tế","Relay · cổng "+str(p_relay))]
        self.network=[("Hai nhánh TCP thật",f"Client → Relay :{p_relay}\nRelay → Server :{p_server}"),("Trạng thái","Chưa gửi nội dung.")]
        self.server=[("Máy chủ nhận trên cổng",f"127.0.0.1:{p_server}"),("Kết nối","Đã chấp nhận kết nối từ Relay.")]
        self.add(f"1. Client → Relay :{p_relay}; Relay → Server :{p_server} — kết nối TCP thành công.")
        self.status="Đã kết nối. Nhập khóa của hai đầu và bấm xử lý bảo mật."
        self.stage=1
    def prepare(self,message,client_password,amount=100000,identity="An"):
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
            self.identity=identity.strip()
            if not self.identity or len(self.identity.encode())>64 or "|" in self.identity:raise ValueError("Tên danh tính phải từ 1–64 byte, không chứa |.")
            if self.secure:
                if not client_password:raise ValueError("Nhập khóa xác thực của An.")
                # Challenge is an actual reverse TCP message sent by the server.
                self.challenge=os.urandom(16)
                got=self.wire.reply(self.salt+self.challenge,"Thử thách xác thực từ Server")
                self.ck=password_key(client_password,got[:16])
                proof=mac(self.ck,b"AUTH|"+self.identity.encode()+b"|"+got)
                self.packet=json_bytes({"id":self.identity,"proof":b64(proof)})
                self.client=[("Danh tính",self.identity),("Thử thách Server gửi",b64(got[16:])),("Bằng chứng tạo từ khóa đã nhập",b64(proof))]
                self.server=[("Thử thách vừa gửi cho Client",b64(self.challenge)),("Trạng thái","Chờ bằng chứng xác thực.")]
                self.add("2. Server → Client: gửi thử thách ngẫu nhiên và salt công khai.")
            else:
                self.packet=self.identity.encode();self.client=[("Danh tính tự khai báo",self.identity),("Bằng chứng","Không yêu cầu.")]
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
        self.server += [("Trạng thái","Đang chờ Relay chuyển gói chính.")]
        self.status="Gói đang ở Relay."
        self.stage=3;self.tone="neutral"
    def deliver_baseline(self):
        if self.index!=4 or self.stage!=3 or self.baseline_received is not None:raise ValueError("Không có gói gốc cần chuyển.")
        self.baseline_received=self.wire.forward(name="Chuyển yêu cầu gốc #1")
        self.server=[("Gói gốc đã đến Server","Chờ kiểm tra")]
        self.add("Relay → Server: gói gốc #1.")
    def check_baseline(self,server_password):
        if self.baseline_received is None or self.baseline_accepted is not None:raise ValueError("Chưa có gói gốc chờ kiểm tra.")
        if not server_password:raise ValueError("Nhập khóa Server.")
        self.server_password=server_password
        ok,reason,fields=self._check_replay(self.baseline_received,server_password)
        self.baseline_accepted=ok
        reply=self.wire.response(reason)
        self.server=fields+[("Phản hồi gói gốc",reply)]
        self.client.insert(0,("Phản hồi gói gốc",reply))
        self.add("Server → Client: phản hồi gói gốc "+reply)
        self.status="Có thể phát lại gói #1." if ok else "Gói gốc bị từ chối. Kiểm tra lại khóa."
    def deliver(self):
        if self.index==4:raise ValueError("Dùng nút chuyển gói gốc hoặc phát lại.")
        self.need(4)
        if self.delivered is not None:raise ValueError("Gói đã chuyển đến Server.")
        self.delivered=self.wire.forward(self.outgoing,name="Gói chuyển đến Server")
        self.server=self._wire_fields(self.delivered)+[("Trạng thái","Chờ Server kiểm tra.")]
        self.add("Relay → Server: đã chuyển gói.")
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
        if self.replay_received is not None or self.delivered is not None:raise ValueError("Gói đã chuyển; hãy để máy chủ kiểm tra.")
        self.outgoing=self.relay_copy
        self.action="none";self.attacked=False
        self.attack_result=[("Thao tác","Chuyển nguyên gói, không can thiệp.") if self.index!=4 else ("Thao tác","Không gửi lại — chỉ giữ yêu cầu gốc đã xử lý.")]
        self.stage=4
        self.add("Relay: chuyển nguyên gói.")
        self.status="Bấm Máy chủ kiểm tra để tiếp tục.";self.tone="neutral"
    def attack(self,guess="",changed=900000,retag=False,identity="An"):
        if self.stage not in (3,4) or not self.captured:raise ValueError("Hãy bắt gói trước khi tấn công.")
        if self.delivered is not None:raise ValueError("Gói đã tới Server. Làm phiên mới nếu muốn tấn công lại.")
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
            identity=identity.strip()
            if not identity or "|" in identity or len(identity.encode())>64:raise ValueError("Nhập danh tính 1–64 byte, không chứa |.")
            if self.secure:
                if not guess:raise ValueError("Nhập khóa đoán để tạo bằng chứng giả.")
                public_challenge=next(ev.data for ev in self.wire.events if ev.name=="Thử thách xác thực từ Server")
                fake_key=password_key(guess,public_challenge[:16])
                tag=mac(fake_key,b"AUTH|"+identity.encode()+b"|"+public_challenge)
                outgoing=json_bytes({"id":identity,"proof":b64(tag)})
                self.attack_result=[("Giả danh",identity),("Bằng chứng tự tạo bằng khóa đã nhập",b64(tag)),("Tiếp theo","Máy chủ chưa kiểm tra.")]
            else:
                outgoing=identity.encode();self.attack_result=[("Giả danh",identity),("Bằng chứng","Không có — chỉ tự khai báo tên.")]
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
            if self.baseline_accepted is not True:raise ValueError("Máy chủ phải chấp nhận gói gốc trước khi phát lại.")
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
                if self.delivered is None:self.deliver()
                received=self.delivered
                self.add("Server kiểm tra gói thực nhận.")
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
                    self.accepted=obj["id"]==self.expected_identity and hmac.compare_digest(got,expected)
                    self.server=[("Danh tính khai báo",obj["id"]),("So sánh","GIỐNG NHAU" if self.accepted else "KHÁC NHAU"),("Bằng chứng nhận được",b64(got)),("Bằng chứng Server tự tính",b64(expected))]
                else:
                    self.accepted=received.decode()==self.expected_identity;self.server=[("Tên tự khai báo",received.decode()),("Kiểm tra","Không có bằng chứng danh tính.")]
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


# ----------------- Presentation helpers -----------------
# This console interprets public application-layer frames only. It cannot inspect
# the endpoint key state; packet views are derived exclusively from Wire.events.
def packet_fields(index,secure,event,events):
    data=event.data
    if event.name=="Phản hồi máy chủ":
        return [("Phản hồi kỹ thuật",data.decode("utf-8","replace"))]
    if event.name=="Thử thách xác thực từ Server":
        return [("Salt công khai",b64(data[:16])),("Thử thách ngẫu nhiên",b64(data[16:]))]
    if event.name=="Khóa công khai B":
        return [("Khóa công khai B",b64(data))]
    if index==0:
        if not secure:return [("Bản rõ",data.decode("utf-8","replace"))]
        return [("Bản mã",b64(data[28:-16])),("Nonce",b64(data[16:28])),("Thẻ AES-GCM",b64(data[-16:])),("Salt công khai",b64(data[:16]))]
    if index==1:
        if not secure:return [("Danh tính tự khai báo",data.decode("utf-8","replace"))]
        obj=json.loads(data)
        return [("Danh tính",obj["id"]),("Bằng chứng HMAC",obj["proof"])]
    if index==2:
        return [("Khóa công khai A" if secure else "KHÓA PHIÊN GỬI TRỰC TIẾP",b64(data[:32])),
                ("Bản mã kiểm chứng",b64(data[44:-16])),("Nonce",b64(data[32:44])),("Thẻ AES-GCM",b64(data[-16:]))]
    if index==3:
        if secure:return [("Nội dung",amount_text(data[48:])),("HMAC",b64(data[16:48])),("Salt",b64(data[:16]))]
        return [("Nội dung",amount_text(data))]
    return [("Số thứ tự",f"#{struct.unpack('!Q',data[16:24])[0]}"),("Bản mã",b64(data[36:-16])),("Thẻ AES-GCM",b64(data[-16:]))]

DARK="#101923";PANEL="#182635";BLOCK="#0C141E";LINE="#324454";WHITE="#F3F7FA";MUTED="#A5B8C8";GREEN="#7CE0AC";RED="#FF9AA2";AMBER="#F5C66C";BLUE="#80BAFF"
LIGHT="#F1F5F9";INK="#23394B";LIGHT_MUTED="#526779";CLIENT_BLUE="#245ABD";SERVER_GREEN="#187248"
FONT="Arial"
def lab(parent,text,size=11,fg=INK,bg=LIGHT,bold=False,**kwargs):
    return tk.Label(parent,text=text,font=(FONT,size,"bold" if bold else "normal"),fg=fg,bg=bg,**kwargs)
class Btn(tk.Label):
    def __init__(self,master,text,command,fg=WHITE,bg="#294359",border=LINE,**kw):
        super().__init__(master,text=text,font=(FONT,11,"bold"),fg=fg,bg=bg,padx=10,pady=7,
                         highlightbackground=border,highlightthickness=1,cursor="hand2",takefocus=1,**kw)
        self.command=command;self.colors=(fg,bg,border);self.enabled=True
        self.bind("<Button-1>",self.click);self.bind("<Return>",self.click);self.bind("<space>",self.click)
    def click(self,event=None):
        if self.enabled:self.command()
    def enable(self,on):
        self.enabled=bool(on);fg,bg,border=self.colors
        self.configure(fg=fg if on else "#8493A3",bg=bg if on else "#C9D1D9" if self.master.cget("bg")==LIGHT else "#273542",
                       highlightbackground=border if on else "#526373",cursor="hand2" if on else "arrow")
    def selected(self,on,active="#285987"):
        self.configure(bg=active if on else PANEL,fg=WHITE if on else MUTED,highlightbackground=active if on else LINE)
class Field:
    def __init__(self,parent,text,var,bg=LIGHT,width=19):
        self.frame=tk.Frame(parent,bg=bg)
        dark=bg in (DARK,PANEL,BLOCK)
        lab(self.frame,text,10,MUTED if dark else LIGHT_MUTED,bg,True,anchor="w").pack(fill="x")
        self.entry=tk.Entry(self.frame,textvariable=var,font=(FONT,12),width=width,fg=WHITE if dark else INK,
                            bg=BLOCK if dark else "#FFFFFF",insertbackground=WHITE if dark else INK,
                            disabledforeground=MUTED if dark else INK,disabledbackground=BLOCK if dark else "#E3EAF1",
                            highlightbackground=LINE if dark else "#C5D2DE",highlightthickness=1,relief="flat")
        self.entry.pack(fill="x",ipady=4)
    def show(self,on=True):
        if on and not self.frame.winfo_manager():self.frame.pack(fill="x",pady=(0,5))
        elif not on:self.frame.pack_forget()
    def enable(self,on):self.entry.configure(state="normal" if on else "disabled")
class Readout(tk.Frame):
    def __init__(self,parent,bg=LIGHT,lines=5):
        super().__init__(parent,bg=bg)
        dark=bg in (DARK,PANEL,BLOCK)
        self.text=tk.Text(self,height=lines,width=25,font=(FONT,11),wrap="word",bg=BLOCK if dark else "#FFFFFF",fg=WHITE if dark else INK,
                          relief="flat",highlightthickness=1,highlightbackground=LINE if dark else "#C5D2DE",padx=9,pady=6,cursor="arrow")
        sb=tk.Scrollbar(self,orient="vertical",command=self.text.yview);sb.pack(side="right",fill="y")
        self.text.pack(side="left",fill="both",expand=True);self.text.configure(yscrollcommand=sb.set,state="disabled")
        self.text.tag_configure("k",font=(FONT,10,"bold"),foreground=MUTED if dark else LIGHT_MUTED,spacing1=2)
        self.text.tag_configure("v",font=(FONT,12,"bold"),foreground=GREEN if dark else INK,spacing3=5)
        self.text.tag_configure("mono",font=("Courier",10),foreground=GREEN if dark else INK,spacing3=5)
        self.text.tag_configure("bad",font=(FONT,12,"bold"),foreground=RED if dark else "#B72B34",spacing3=5)
    def set(self,fields):
        self.text.configure(state="normal");self.text.delete("1.0","end")
        for k,v in fields:
            v=str(v)
            if k:self.text.insert("end",str(k)+"\n","k")
            code=len(v)>14 and " " not in v and all(c.isascii() for c in v)
            style="bad" if any(x in v for x in ("TỪ CHỐI","KHÁC NHAU","REJECTED","Thất bại")) else "mono" if code else "v"
            self.text.insert("end",v+"\n",style)
        self.text.configure(state="disabled")
        self.text.yview_moveto(0)

class App:
    def __init__(self,root):
        self.root=root;self.index=0;self.secure=False;self.exp=Experiment(0,False)
        self.capturing=False;self.visible_events=[];self.selected=None
        self.client_pass=tk.StringVar(value=DEMO_KEY);self.server_pass=tk.StringVar(value=DEMO_KEY)
        self.server_port=tk.StringVar(value="0");self.requested_port=0;self.client_port=tk.StringVar(value="")
        self.client_host=tk.StringVar(value=HOST);self.message=tk.StringVar(value=MESSAGE);self.amount=tk.StringVar(value=str(ORIGINAL))
        self.identity=tk.StringVar(value="An");self.server_identity=tk.StringVar(value="An");self.fake_identity=tk.StringVar(value="An")
        self.guess=tk.StringVar(value="");self.changed=tk.StringVar(value="900000");self.retag=tk.BooleanVar(value=False)
        self.client_win=tk.Toplevel(root);self.server_win=tk.Toplevel(root)
        root.title("Mini VPN Security Lab v5 — ATTACKER");root.configure(bg=DARK);root.protocol("WM_DELETE_WINDOW",self.close)
        for win,title in [(self.client_win,"Mini VPN — CLIENT"),(self.server_win,"Mini VPN — SERVER")]:
            win.title(title);win.configure(bg=LIGHT);win.protocol("WM_DELETE_WINDOW",win.withdraw);win.minsize(335,350)
        root.minsize(610,630)
        self.build_attacker();self.build_client();self.build_server()
        self.arrange();self.render()
    def arrange(self):
        sw,sh=self.root.winfo_screenwidth(),self.root.winfo_screenheight()
        top=32;left=max(340,min(470,int(sw*.34)));w=max(610,min(1050,sw-left-38))
        h=max(660,min(880,sh-85));each=max(360,min(450,(sh-86)//2))
        self.client_win.geometry(f"{left}x{each}+8+{top}")
        self.server_win.geometry(f"{left}x{each}+8+{top+each+18}")
        self.root.geometry(f"{w}x{h}+{left+24}+{top}")
        for win in (self.client_win,self.server_win):win.deiconify()
        self.root.lift()
    def open_role(self,win):win.deiconify();win.lift()
    def build_attacker(self):
        header=tk.Frame(self.root,bg=DARK,padx=16,pady=9);header.pack(fill="x")
        lab(header,"ATTACKER CONSOLE",20,WHITE,DARK,True).pack(side="left")
        tools=tk.Frame(header,bg=DARK);tools.pack(side="right")
        Btn(tools,"Client",lambda:self.open_role(self.client_win)).pack(side="left",padx=2)
        Btn(tools,"Server",lambda:self.open_role(self.server_win)).pack(side="left",padx=2)
        Btn(tools,"Xếp cửa sổ",self.arrange).pack(side="left",padx=2)
        nav=tk.Frame(self.root,bg=DARK,padx=12);nav.pack(fill="x")
        self.tabs=[]
        for i,n in enumerate(NAMES):
            b=Btn(nav,n,lambda j=i:self.choose(j),bg=PANEL);b.pack(side="left",expand=True,fill="x",padx=2);self.tabs.append(b)
        modes=tk.Frame(self.root,bg=DARK,padx=14,pady=7);modes.pack(fill="x")
        self.mode_off=Btn(modes,"Không bảo vệ",lambda:self.mode(False),bg=PANEL);self.mode_off.pack(side="left",fill="x",expand=True,padx=(0,3))
        self.mode_on=Btn(modes,"Có bảo vệ",lambda:self.mode(True),bg=PANEL);self.mode_on.pack(side="left",fill="x",expand=True,padx=(3,0))
        self.mode_hint=lab(self.root,"",10,MUTED,DARK,anchor="w");self.mode_hint.pack(fill="x",padx=16)
        status=tk.Frame(self.root,bg=PANEL,padx=12,pady=7);status.pack(fill="x",padx=14,pady=(5,7))
        self.capture_btn=Btn(status,"Bắt gói tin",self.start_capture,fg=DARK,bg=GREEN,border=GREEN);self.capture_btn.pack(side="left")
        self.reset_btn=Btn(status,"Phiên mới",self.reset);self.reset_btn.pack(side="left",padx=5)
        self.status=lab(status,"",10,MUTED,PANEL,anchor="w",justify="left");self.status.pack(side="left",fill="x",expand=True,padx=5)
        self.counter=lab(status,"0 gói",11,GREEN,PANEL,True);self.counter.pack(side="right")
        # Scroll the console on small laptop screens while keeping its toolbar visible.
        outer=tk.Frame(self.root,bg=DARK);outer.pack(fill="both",expand=True,padx=14,pady=(0,12))
        self.canvas=tk.Canvas(outer,bg=DARK,highlightthickness=0)
        sc=tk.Scrollbar(outer,orient="vertical",command=self.canvas.yview);sc.pack(side="right",fill="y")
        self.canvas.pack(side="left",fill="both",expand=True);self.canvas.configure(yscrollcommand=sc.set)
        self.body=tk.Frame(self.canvas,bg=DARK)
        self.canvas_window=self.canvas.create_window((0,0),window=self.body,anchor="nw")
        self.canvas.bind("<Configure>",lambda e:self.canvas.itemconfigure(self.canvas_window,width=e.width))
        self.body.bind("<Configure>",lambda e:self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<MouseWheel>",lambda e:self.canvas.yview_scroll(-1 if e.delta>0 else 1,"units"))
        self.body.bind("<MouseWheel>",lambda e:self.canvas.yview_scroll(-1 if e.delta>0 else 1,"units"))
        # Packet list and selected detail sit side-by-side, giving the response area room.
        packetboard=tk.Frame(self.body,bg=DARK);packetboard.pack(fill="x",pady=(0,7))
        packetboard.columnconfigure(0,weight=1,uniform="packet");packetboard.columnconfigure(1,weight=1,uniform="packet")
        self.card=tk.Frame(packetboard,bg=PANEL,padx=8,pady=7,highlightbackground=LINE,highlightthickness=1)
        self.card.grid(row=0,column=0,sticky="nsew",padx=(0,4))
        lab(self.card,"GÓI TIN BẮT ĐƯỢC",10,MUTED,PANEL,True,anchor="w").pack(fill="x")
        st=ttk.Style(self.root)
        try:st.theme_use("clam")
        except tk.TclError:pass
        st.configure("Lab.Treeview",background=BLOCK,fieldbackground=BLOCK,foreground=WHITE,rowheight=26,font=(FONT,10),borderwidth=0)
        st.configure("Lab.Treeview.Heading",background="#293B4B",foreground=WHITE,font=(FONT,10,"bold"),relief="flat")
        st.map("Lab.Treeview",background=[("selected","#315C83")],foreground=[("selected",WHITE)])
        cols=("no","path","kind","size")
        tf=tk.Frame(self.card,bg=PANEL);tf.pack(fill="both",expand=True,pady=(4,0))
        self.table=ttk.Treeview(tf,columns=cols,show="headings",height=6,style="Lab.Treeview",selectmode="browse")
        for c,t,w in zip(cols,("STT","Nguồn → Đích","Gói tin","Byte"),(42,137,107,45)):
            self.table.heading(c,text=t);self.table.column(c,width=w,minwidth=40 if c in ("no","size") else 70,stretch=c not in ("no","size"),anchor="w")
        ts=tk.Scrollbar(tf,orient="vertical",command=self.table.yview);ts.pack(side="right",fill="y")
        self.table.configure(yscrollcommand=ts.set);self.table.pack(side="left",fill="both",expand=True)
        self.table.bind("<<TreeviewSelect>>",self.select_packet)
        detail=tk.Frame(packetboard,bg=PANEL,padx=8,pady=7,highlightbackground=LINE,highlightthickness=1)
        detail.grid(row=0,column=1,sticky="nsew",padx=(4,0))
        lab(detail,"PAYLOAD ĐƯỢC CHỌN",10,MUTED,PANEL,True,anchor="w").pack(fill="x")
        detailbar=tk.Frame(detail,bg=PANEL);detailbar.pack(fill="x")
        self.packet_title=lab(detailbar,"Chưa bắt gói",10,MUTED,PANEL,anchor="w");self.packet_title.pack(side="left",fill="x",expand=True)
        self.raw_btn=Btn(detailbar,"HEX / Base64",self.raw_packet);self.raw_btn.pack(side="right")
        self.payload=Readout(detail,PANEL,7);self.payload.pack(fill="both",expand=True,pady=(4,0))
        action=self.section(self.body,"THAO TÁC TẤN CÔNG")
        self.fields=tk.Frame(action,bg=PANEL);self.fields.pack(fill="x")
        self.fake_field=Field(self.fields,"Danh tính giả mạo",self.fake_identity,PANEL)
        self.guess_field=Field(self.fields,"Khóa thử",self.guess,PANEL)
        self.change_field=Field(self.fields,"Sửa số tiền thành (đ)",self.changed,PANEL)
        self.retag_btn=tk.Checkbutton(self.fields,text="Tạo HMAC mới bằng khóa thử",variable=self.retag,command=self.render,
                                     font=(FONT,10),bg=PANEL,fg=WHITE,activebackground=PANEL,activeforeground=WHITE,selectcolor=BLOCK)
        self.keyrow=tk.Frame(action,bg=PANEL)
        self.gen_btn=Btn(self.keyrow,"Tạo khóa thử",self.new_guess);self.gen_btn.pack(side="left")
        self.steal_btn=Btn(self.keyrow,"Dùng khóa bắt được",self.use_leaked_key);self.steal_btn.pack(side="left",padx=4)
        actions=tk.Frame(action,bg=PANEL);actions.pack(fill="x",pady=(5,0))
        self.attack_btn=Btn(actions,"Tấn công",self.attack,fg="#251014",bg=RED,border=RED);self.attack_btn.pack(side="left",fill="x",expand=True,padx=(0,3))
        self.forward_btn=Btn(actions,"Chuyển gói đến Server",self.forward);self.forward_btn.pack(side="right",fill="x",expand=True,padx=(3,0))
        response=self.section(self.body,"PHẢN HỒI MÁY CHỦ  ·  SERVER → CLIENT")
        self.reply=lab(response,"—",14,MUTED,BLOCK,True,anchor="w",padx=9,pady=8);self.reply.pack(fill="x",pady=(2,4))
        self.outcome=lab(response,"Chờ thao tác",12,MUTED,PANEL,True,anchor="w",justify="left",wraplength=650)
        self.outcome.pack(fill="x",pady=(2,1))
        self.local_result=Readout(response,PANEL,4);self.local_result.pack(fill="x",pady=(3,0))
        self.body.bind("<Configure>",lambda e:self.outcome.configure(wraplength=max(300,e.width-35)),add="+")
    def section(self,parent,title):
        frame=tk.Frame(parent,bg=PANEL,padx=10,pady=7,highlightbackground=LINE,highlightthickness=1)
        frame.pack(fill="x",pady=(0,7))
        lab(frame,title,10,MUTED,PANEL,True,anchor="w").pack(fill="x")
        return frame
    def endpoint_header(self,w,title,accent):
        h=tk.Frame(w,bg=accent,padx=13,pady=8);h.pack(fill="x")
        lab(h,title,17,WHITE,accent,True).pack(side="left")
        mode=lab(h,"",10,WHITE,accent,True);mode.pack(side="right");return mode
    def endpoint_body(self,w):
        outer=tk.Frame(w,bg=LIGHT);outer.pack(fill="both",expand=True)
        cv=tk.Canvas(outer,bg=LIGHT,highlightthickness=0)
        sc=tk.Scrollbar(outer,orient="vertical",command=cv.yview);sc.pack(side="right",fill="y")
        cv.pack(side="left",fill="both",expand=True);cv.configure(yscrollcommand=sc.set)
        body=tk.Frame(cv,bg=LIGHT,padx=11,pady=6)
        wid=cv.create_window((0,0),window=body,anchor="nw")
        cv.bind("<Configure>",lambda e:cv.itemconfigure(wid,width=e.width))
        body.bind("<Configure>",lambda e:cv.configure(scrollregion=cv.bbox("all")))
        return body
    def build_client(self):
        self.c_mode=self.endpoint_header(self.client_win,"CLIENT",CLIENT_BLUE)
        body=self.endpoint_body(self.client_win)
        row=tk.Frame(body,bg=LIGHT);row.pack(fill="x")
        self.c_host=Field(row,"IP Server",self.client_host);self.c_host.frame.pack(side="left",fill="x",expand=True,padx=(0,4))
        self.c_port=Field(row,"Port Server",self.client_port,width=8);self.c_port.frame.pack(side="left",fill="x",expand=True)
        row=tk.Frame(body,bg=LIGHT);row.pack(fill="x",pady=(4,4))
        self.connect_btn=Btn(row,"Kết nối",self.connect,fg=WHITE,bg=CLIENT_BLUE,border=CLIENT_BLUE);self.connect_btn.pack(side="left")
        self.c_status=lab(row,"Chưa kết nối",10,LIGHT_MUTED,LIGHT,anchor="w",justify="left");self.c_status.pack(side="left",fill="x",expand=True,padx=5)
        self.c_form=tk.Frame(body,bg=LIGHT);self.c_form.pack(fill="x")
        self.c_message=Field(self.c_form,"Nội dung gửi",self.message)
        self.c_amount=Field(self.c_form,"Số tiền (đ)",self.amount)
        self.c_id=Field(self.c_form,"Danh tính",self.identity)
        self.c_key=Field(self.c_form,"Khóa bí mật (mẫu)",self.client_pass)
        self.send_btn=Btn(body,"Gửi dữ liệu",self.send,fg=WHITE,bg=CLIENT_BLUE,border=CLIENT_BLUE);self.send_btn.pack(fill="x",pady=3)
        self.c_reply=lab(body,"Phản hồi: —",11,CLIENT_BLUE,LIGHT,True,anchor="w",justify="left",wraplength=410);self.c_reply.pack(fill="x",pady=2)
        self.c_out=Readout(body,LIGHT,4);self.c_out.pack(fill="both",expand=True,pady=(2,0))
    def build_server(self):
        self.s_mode=self.endpoint_header(self.server_win,"SERVER",SERVER_GREEN)
        body=self.endpoint_body(self.server_win)
        self.s_port=Field(body,"Port lắng nghe (0 = tự chọn)",self.server_port,width=10);self.s_port.show()
        row=tk.Frame(body,bg=LIGHT);row.pack(fill="x",pady=3)
        self.listen_btn=Btn(row,"Lắng nghe",self.listen,fg=WHITE,bg=SERVER_GREEN,border=SERVER_GREEN);self.listen_btn.pack(side="left")
        self.s_status=lab(row,"Chưa lắng nghe",10,LIGHT_MUTED,LIGHT,anchor="w",justify="left");self.s_status.pack(side="left",fill="x",expand=True,padx=5)
        self.s_form=tk.Frame(body,bg=LIGHT);self.s_form.pack(fill="x")
        self.s_id=Field(self.s_form,"Danh tính hợp lệ",self.server_identity)
        self.s_key=Field(self.s_form,"Khóa bí mật (mẫu)",self.server_pass)
        self.check_btn=Btn(body,"Kiểm tra & phản hồi",self.check,fg=WHITE,bg=SERVER_GREEN,border=SERVER_GREEN);self.check_btn.pack(fill="x",pady=3)
        self.s_reply=lab(body,"Quyết định: —",11,SERVER_GREEN,LIGHT,True,anchor="w",wraplength=410,justify="left");self.s_reply.pack(fill="x",pady=2)
        self.s_out=Readout(body,LIGHT,5);self.s_out.pack(fill="both",expand=True,pady=(2,0))
    def close(self):
        self.exp.close();self.root.destroy()
    def safe(self,fn):
        try:fn()
        except Exception as ex:messagebox.showerror("Không thể thực hiện",str(ex),parent=self.root)
        self.render()
    def reset(self):
        self.exp.close();self.exp=Experiment(self.index,self.secure)
        self.capturing=False;self.selected=None;self.visible_events=[]
        self.client_port.set("");self.server_port.set(str(self.requested_port));self.guess.set("");self.retag.set(False)
        self.render()
    def choose(self,index):
        if index!=self.index:self.index=index;self.reset()
    def mode(self,secure):
        if secure!=self.secure:self.secure=secure;self.reset()
    def listen(self):
        def act():
            p=int(self.server_port.get())
            if not 0<=p<=65535:raise ValueError("Port từ 0 đến 65535.")
            self.exp.listen(p);self.requested_port=p;self.server_port.set(str(self.exp.wire.ports[1]));self.client_port.set(str(self.exp.wire.ports[1]))
        self.safe(act)
    def connect(self):
        def act():
            if self.client_host.get().strip() not in ("127.0.0.1","localhost"):raise ValueError("Lab chỉ kết nối localhost.")
            if not self.exp.wire:raise ValueError("Hãy mở Server và bấm Lắng nghe.")
            if int(self.client_port.get())!=self.exp.wire.ports[1]:raise ValueError("Port chưa trùng với Server đang lắng nghe.")
            self.exp.connect()
        self.safe(act)
    def send(self):
        def act():
            e=self.exp
            # Validate the inputs before committing an experiment, so they can be corrected on error.
            amount=int(self.amount.get()) if self.index in (3,4) else ORIGINAL
            e.prepare(self.message.get(),self.client_pass.get(),amount,self.identity.get())
            e.transmit(self.server_pass.get())
            if self.capturing:e.capture()
        self.safe(act)
    def start_capture(self):
        def act():
            self.capturing=True
            if self.exp.stage in (3,4) and not self.exp.captured:self.exp.capture()
        self.safe(act)
    def forward(self):
        def act():
            e=self.exp
            if self.index==4:e.deliver_baseline()
            else:
                if e.stage==3:e.skip()
                # Preserve the result of a read attempt; it does not change the payload.
                e.deliver()
        self.safe(act)
    def attack(self):
        def act():
            if not self.primary_selected():raise ValueError("Chọn gói Client → Relay để thực hiện.")
            e=self.exp
            e.attack(self.guess.get(),int(self.changed.get()) if self.index==3 else 900000,self.retag.get(),self.fake_identity.get())
            if self.index in (1,3):e.deliver()  # Send changed/forged bytes immediately.
        self.safe(act)
    def check(self):
        def act():
            e=self.exp
            if self.index==4 and e.baseline_received is not None and e.baseline_accepted is None:
                e.check_baseline(self.server_pass.get())
            else:
                if self.index==1:
                    name=self.server_identity.get().strip()
                    if not name:raise ValueError("Nhập danh tính hợp lệ.")
                    e.expected_identity=name
                e.verify(self.server_pass.get());e.respond()
        self.safe(act)
    def new_guess(self):self.guess.set(b64(fresh_key()))
    def use_leaked_key(self):
        if self.index==2 and not self.secure and self.primary_selected():
            # Copy directly from selected captured bytes, never from endpoint key state.
            self.guess.set(b64(self.visible_events[self.selected].data[:32]))
    def primary_selected(self):
        return self.selected is not None and 0<=self.selected<len(self.visible_events) and self.visible_events[self.selected].name=="Gói chính Client → Relay"
    def update_packets(self):
        old=self.selected
        events=list(self.exp.wire.events) if self.capturing and self.exp.wire else []
        if events==self.visible_events:return
        self.visible_events=events
        self.table.delete(*self.table.get_children())
        for i,ev in enumerate(events):
            path=ev.direction.replace(" (qua Relay)","")
            kind={"Gói chính Client → Relay":"Dữ liệu gửi","Thử thách xác thực từ Server":"Thử thách","Khóa công khai B":"Khóa công khai B","Phản hồi máy chủ":"Phản hồi","Gói chuyển đến Server":"Chuyển tiếp","Chuyển yêu cầu gốc #1":"Gói gốc","Relay phát lại nguyên gói #1":"Phát lại"}.get(ev.name,ev.name)
            self.table.insert("","end",iid=str(i),values=(f"{i+1:03}",path,kind,len(ev.data)))
        primary=next((i for i,x in enumerate(events) if x.name=="Gói chính Client → Relay"),None)
        if primary is not None and (old is None or old>=len(events) or self.exp.stage==3 and not self.primary_selected()):
            self.selected=primary
        elif old is not None and old<len(events):self.selected=old
        else:self.selected=0 if events else None
        if self.selected is not None:
            self.table.selection_set(str(self.selected));self.table.see(str(self.selected))
    def select_packet(self,event=None):
        selected=self.table.selection()
        if selected:
            self.selected=int(selected[0])
            self.render_packet();self.render_controls()
    def raw_packet(self):
        if self.selected is None:return
        ev=self.visible_events[self.selected]
        w=tk.Toplevel(self.root);w.title("Payload đã bắt — "+ev.name);w.geometry("680x420")
        t=tk.Text(w,font=("Courier",11),wrap="word",padx=10,pady=10)
        t.pack(fill="both",expand=True)
        t.insert("1.0",ev.direction+" | "+str(len(ev.data))+" byte\n\nBASE64\n"+b64(ev.data)+"\n\nHEX\n"+ev.data.hex(" ").upper())
        t.configure(state="disabled")
    def render_packet(self):
        if self.selected is not None and self.selected<len(self.visible_events):
            ev=self.visible_events[self.selected]
            self.packet_title.configure(text=f"#{self.selected+1:03}  ·  {ev.direction}  ·  {len(ev.data)} byte")
            self.payload.set(packet_fields(self.index,self.secure,ev,self.visible_events))
        else:
            self.packet_title.configure(text="Chưa có dữ liệu")
            self.payload.set([("","Bắt gói tin để quan sát payload.")])
        self.raw_btn.enable(self.selected is not None and self.selected<len(self.visible_events))
    def render_controls(self):
        e=self.exp;i=self.index;stage=e.stage
        pending=stage in (3,4) and e.delivered is None and e.replay_received is None
        ready=pending and e.captured and self.primary_selected() and (i!=4 or e.baseline_accepted is True)
        self.capture_btn.configure(text="Đang bắt gói ✓" if self.capturing else "Bắt gói tin")
        self.capture_btn.enable(not self.capturing)
        self.fake_field.show(i==1)
        show_guess=i==2 or self.secure and (i in (0,1) or i==3 and self.retag.get())
        self.guess_field.show(show_guess);self.guess_field.enable(ready)
        self.fake_field.enable(ready);self.change_field.show(i==3);self.change_field.enable(ready)
        if i==3 and self.secure:
            if not self.retag_btn.winfo_manager():self.retag_btn.pack(anchor="w")
        else:self.retag_btn.pack_forget()
        self.retag_btn.configure(state="normal" if ready else "disabled")
        if i==1 or i==3 or show_guess:
            self.fields.pack(fill="x",before=self.attack_btn.master)
        else:self.fields.pack_forget()
        if i==2:
            if not self.keyrow.winfo_manager():self.keyrow.pack(fill="x",pady=(2,0),before=self.attack_btn.master)
            if self.secure:self.steal_btn.pack_forget()
            elif not self.steal_btn.winfo_manager():self.steal_btn.pack(side="left",padx=4)
        else:self.keyrow.pack_forget()
        self.gen_btn.enable(ready);self.steal_btn.enable(ready)
        labels=["Thử giải mã" if self.secure else "Đọc bản rõ","Giả mạo & gửi","Thử giải mã","Sửa & gửi","Gửi lại gói đã chọn"]
        self.attack_btn.configure(text=labels[i]);self.attack_btn.enable(ready)
        self.forward_btn.configure(text="Chuyển gói gốc" if i==4 else "Chuyển gói đến Server")
        self.forward_btn.enable(pending and (i!=4 or e.baseline_received is None))
    def render(self):
        e=self.exp;i=self.index;stage=e.stage;connected=e.wire is not None and e.wire.connected
        for j,b in enumerate(self.tabs):b.selected(j==i)
        self.mode_off.selected(not self.secure,"#913E45");self.mode_on.selected(self.secure,"#26724B")
        descriptions=[("Bản rõ","AES-GCM"),("Danh tính tự khai","PSK + HMAC"),("Gửi khóa trực tiếp","X25519 + HKDF"),("Không HMAC","HMAC-SHA256"),("AES-GCM, tắt kiểm tra trùng","AES-GCM + kiểm tra số thứ tự")]
        mode=descriptions[i][int(self.secure)]
        self.mode_hint.configure(text=NAMES[i]+"  ·  "+mode)
        self.c_mode.configure(text=NAMES[i]);self.s_mode.configure(text=NAMES[i])
        self.listen_btn.enable(e.wire is None);self.s_port.enable(e.wire is None)
        self.connect_btn.enable(e.wire is not None and not connected)
        self.c_host.enable(not connected);self.c_port.enable(not connected)
        self.s_status.configure(text=("127.0.0.1:"+str(e.wire.ports[1])+(" · Kết nối" if connected else " · Lắng nghe")) if e.wire else "Chưa lắng nghe",fg=SERVER_GREEN if e.wire else LIGHT_MUTED)
        self.c_status.configure(text=("Đã kết nối qua Relay :"+str(e.wire.ports[0])) if connected else "Chưa kết nối",fg=CLIENT_BLUE if connected else LIGHT_MUTED)
        self.c_message.show(i in (0,2));self.c_amount.show(i in (3,4));self.c_id.show(i==1)
        keys=i==4 or self.secure and i in (0,1,3)
        self.c_key.show(keys);self.s_key.show(keys);self.s_id.show(i==1)
        for f in (self.c_message,self.c_amount,self.c_id,self.c_key):f.enable(stage<=1)
        self.s_key.enable(stage<5 and (i!=4 or e.baseline_accepted is None))
        self.s_id.enable(stage<5)
        names=["Mã hóa & gửi" if self.secure else "Gửi bản rõ","Gửi danh tính" if not self.secure else "Tạo bằng chứng & gửi","Tạo khóa & gửi","Gửi yêu cầu" if not self.secure else "Tạo HMAC & gửi","Gửi yêu cầu #1"]
        self.send_btn.configure(text=names[i]);self.send_btn.enable(stage==1)
        pending_server=(i==4 and ((e.baseline_received is not None and e.baseline_accepted is None) or (e.replay_received is not None and stage==4))) or (i!=4 and e.delivered is not None and stage==4)
        self.check_btn.enable(pending_server)
        self.check_btn.configure(text="Giải mã & phản hồi" if i in (0,2) and (self.secure or i==2) else "Kiểm tra & phản hồi")
        if i in (0,2,3,4) or i==1:self.c_form.pack(fill="x",before=self.send_btn)
        if i==1 or keys:
            self.s_form.pack(fill="x",before=self.check_btn)
        else:self.s_form.pack_forget()
        client_fields=[(k,v) for k,v in e.client if not k.startswith("Phản hồi")]
        server_fields=[(k,v) for k,v in e.server if not k.startswith("Phản hồi")]
        # Put the actual decoded content/decision first, not repeated status or key identifiers.
        priorities=("Nội dung máy chủ đọc được","Giải mã kiểm chứng","Tổng xử lý giả lập","Nội dung nhận được","So sánh","Quyết định")
        server_fields.sort(key=lambda item: priorities.index(item[0]) if item[0] in priorities else len(priorities))
        self.c_out.set(client_fields or [("","Chưa có dữ liệu gửi.")])
        self.s_out.set(server_fields or [("","Chưa nhận dữ liệu.")])
        all_replies=[ev.data.decode("utf-8","replace") for ev in e.wire.events if ev.name=="Phản hồi máy chủ"] if e.wire else []
        final=all_replies[-1] if all_replies else "—"
        self.c_reply.configure(text="Phản hồi: "+final)
        self.s_reply.configure(text="Quyết định: "+final,fg="#B72B34" if "REJECTED" in final else SERVER_GREEN)
        self.update_packets();self.counter.configure(text=f"{len(self.visible_events)} gói")
        self.render_packet();self.render_controls()
        statuses="Mở Server → Lắng nghe" if e.wire is None else "Client → Kết nối" if not connected else "Client → Gửi" if stage==1 else "Chờ thao tác" if stage==3 else "Chờ Server kiểm tra" if stage==4 else "Hoàn thành • Phiên mới để thử lại"
        if stage==3:
            if i==4 and e.baseline_received is not None:
                statuses="Server → Kiểm tra gói gốc" if e.baseline_accepted is None else "Chọn gói gốc để phát lại" if e.baseline_accepted else "Gói gốc bị từ chối • Phiên mới"
            elif not self.capturing:statuses="Gói ở Relay • Bấm Bắt gói"
            else:statuses="Chọn gói Client gửi"
        if stage==4 and i!=4 and e.delivered is None:statuses="Chuyển gói đến Server"
        self.status.configure(text=statuses)
        visible_replies=[ev.data.decode("utf-8","replace") for ev in self.visible_events if ev.name=="Phản hồi máy chủ"]
        observed_reply="  →  ".join(visible_replies) if visible_replies else "Chưa có phản hồi quan sát được"
        self.reply.configure(text=observed_reply,fg=RED if visible_replies and "REJECTED" in visible_replies[-1] else GREEN if visible_replies else MUTED)
        result=[(k,v) for k,v in e.attack_result if k not in ("Phản hồi quan sát được","Tiếp theo","Kết luận","Kết quả")]
        if not e.attacked:
            outcome="Chờ thao tác" if not e.captured else "Đã bắt gói"
            color=MUTED
        elif e.action=="read":
            ok=any("giải mã thành công" in k or "Đọc bản rõ thành công" in k for k,v in e.attack_result)
            outcome="ĐỌC ĐƯỢC NỘI DUNG" if ok else "KHÔNG ĐỌC ĐƯỢC NỘI DUNG"
            color=RED if ok else GREEN
        elif stage==6 and visible_replies:
            if e.action=="modify" and e.outgoing==e.relay_copy:
                outcome="Nội dung không thay đổi";color=AMBER
            else:
                ok=visible_replies[-1]=="ACCEPTED"
                outcome="TẤN CÔNG THÀNH CÔNG" if ok else "TẤN CÔNG BỊ TỪ CHỐI";color=RED if ok else GREEN
        else:
            outcome="Đã gửi — chờ phản hồi";color=AMBER
        self.outcome.configure(text=outcome,fg=color)
        self.local_result.set(result or [("","—")])

def scenario(index,secure,attack=True,guess="SaiKhoa",client=DEMO_KEY,server=DEMO_KEY,retag=False):
    e=Experiment(index,secure)
    try:
        e.listen(0)
        assert e.wire and not e.wire.connected and e.stage==0
        e.connect();assert e.wire.connected
        e.prepare(MESSAGE,client)
        e.transmit(server)
        assert e.stage==3 and not any(x.name=="Phản hồi máy chủ" for x in e.wire.events)
        assert not any(x.direction=="Relay → Server" for x in e.wire.events)
        e.capture()
        if index==4:
            e.deliver_baseline()
            assert e.baseline_accepted is None
            e.check_baseline(server);assert e.baseline_accepted
        if attack:
            if index==2:guess=b64(e.relay_copy[:32]) if not secure else b64(fresh_key())
            e.attack(guess,900000,retag)
        else:e.skip()
        if index!=4:e.deliver()
        before=sum(ev.name=="Phản hồi máy chủ" for ev in e.wire.events)
        e.verify(server);assert e.stage==5
        assert sum(ev.name=="Phản hồi máy chủ" for ev in e.wire.events)==before
        e.respond();assert e.stage==6
        assert sum(ev.name=="Phản hồi máy chủ" for ev in e.wire.events)==before+1
        for ev in e.wire.events:assert packet_fields(index,secure,ev,e.wire.events)
        return e
    except BaseException:e.close();raise
def self_test():
    for secure in (False,True):
        for i in range(5):
            e=scenario(i,secure)
            try:
                if i==0:assert e.accepted and ("Thất bại" in str(e.attack_result))==secure
                elif i==1:assert e.accepted is (not secure)
                elif i==2:assert e.accepted and e.ck==e.sk and ("Thất bại" in str(e.attack_result))==secure
                elif i==3:assert e.accepted is (not secure)
                else:assert e.accepted is (not secure) and e.count==(1 if secure else 2)
                print(NAMES[i],"/",MODES[i][int(secure)],": OK")
            finally:e.close()
    for i in (0,1,3):
        e=scenario(i,True,attack=False,server="SaiKhoa")
        try:assert not e.accepted
        finally:e.close()
        e=scenario(i,True,attack=False)
        try:assert e.accepted
        finally:e.close()
    e=scenario(0,True,guess=DEMO_KEY)
    try:assert "giải mã thành công" in str(e.attack_result)
    finally:e.close()
    e=scenario(1,True,guess=DEMO_KEY)
    try:assert e.accepted
    finally:e.close()
    e=scenario(3,True,guess=DEMO_KEY,retag=True)
    try:assert e.accepted
    finally:e.close()
    print("10/10 kịch bản chính + các đối chứng khóa đúng/sai, không tấn công, HMAC tạo lại: OK.")
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true",help="Kiểm thử TCP và mật mã, không mở GUI")
    args=parser.parse_args()
    if args.self_test:self_test();return
    root=tk.Tk();App(root);root.mainloop()
if __name__=="__main__":main()
