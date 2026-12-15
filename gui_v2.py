#!/usr/bin/env python3
"""Mini VPN Security Lab — Tkinter launcher for the seven local demo scripts."""
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from dataclasses import dataclass

ROOT = Path(__file__).resolve().parent
VENV_PYTHON = ROOT / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')


def select_gui_python():
    """Apple's legacy Tk can fail before the first window is drawn."""
    if sys.platform != 'darwin' or tk.TkVersion >= 8.6:
        return
    managed = Path(os.environ.get('UV_PYTHON_INSTALL_DIR', Path.home() / '.local/share/uv/python'))
    for python in sorted(managed.glob('cpython-*/bin/python3'), reverse=True):
        if not os.access(python, os.X_OK):
            continue
        check = subprocess.run([str(python), '-c',
                                'import tkinter, sys; sys.exit(tkinter.TkVersion < 8.6)'],
                               stderr=subprocess.DEVNULL)
        if check.returncode == 0:
            os.execv(python, [str(python), str(Path(__file__).resolve()), *sys.argv[1:]])


@dataclass(frozen=True)
class Case:
    name: str
    server_args: tuple = ()
    client_args: tuple = ()
    choice: str = ''
    repeats: int = 1
    expected: str = ''

@dataclass(frozen=True)
class Demo:
    name: str
    goal: str
    server: str
    client: str
    files: tuple
    editable: bool
    cases: tuple

DEMOS = (
    Demo('Nghe lén dữ liệu', 'Quan sát bản rõ trong Wireshark khi không có mã hóa.', 'server.py', 'client.py', (), True, (
        Case('Truyền bản rõ', expected='Server nhận bản rõ; Wireshark có thể đọc thông điệp.'),)),
    Demo('Mã hóa và giải mã', 'So sánh bản rõ với dữ liệu AES-GCM trên đường truyền.', 'server_secure.py', 'client_secure.py', ('crypto_utils.py', 'demo.key'), True, (
        Case('AES-256-GCM', expected='Server giải mã thành công; thông điệp Client không xuất hiện dưới dạng bản rõ.'),)),
    Demo('Trao đổi khóa', 'X25519 + HKDF, đối chiếu fingerprint khóa phiên.', 'server_exchange.py', 'client_exchange.py', ('key_exchange.py', 'psk.key'), True, (
        Case('Một phiên kết nối', expected='Fingerprint hai chiều tương ứng giống nhau; phản hồi SUCCESS.'),
        Case('Hai phiên liên tiếp', repeats=2, expected='Fingerprint tương ứng giống nhau trong mỗi phiên và thay đổi giữa hai phiên.'))),
    Demo('Xác thực danh tính', 'PSK + HMAC-SHA256: kiểm tra cả chấp nhận và từ chối.', 'server_auth.py', 'client_auth_test.py', ('client_auth.py', 'key_exchange.py', 'psk.key', 'wrong_psk.key'), True, (
        Case('PSK chính xác', choice='1', expected='Hai bên xác thực thành công; phản hồi SUCCESS.'),
        Case('PSK sai', choice='2', expected='Client từ chối xác thực Server.'),
        Case('HMAC Client sai', choice='3', expected='Server từ chối xác thực Client; không chấp nhận dữ liệu.'))),
    Demo('Sửa đổi dữ liệu', 'So sánh kiểm tra toàn vẹn khi có và không có AES-GCM.', 'server_tampering.py', 'client_tampering.py', ('crypto_utils.py', 'demo.key'), False, (
        Case('Không bảo mật – bình thường', ('unsecured',), ('unsecured','normal'), expected='ACCEPTED; Value=100.'),
        Case('Không bảo mật – bị sửa đổi', ('unsecured',), ('unsecured','tampered'), expected='ACCEPTED; Server nhận Value=900.'),
        Case('Có bảo mật – bình thường', ('secured',), ('secured','normal'), expected='ACCEPTED; kiểm tra toàn vẹn thành công.'),
        Case('Có bảo mật – bị sửa đổi', ('secured',), ('secured','tampered'), expected='REJECTED; thẻ xác thực không hợp lệ.'))),
    Demo('Tấn công phát lại', 'Kiểm tra phát lại bản rõ, bản mã và số thứ tự được xác thực.', 'server_replay.py', 'client_replay.py', ('replay_utils.py', 'demo.key'), False, (
        Case('Không bảo mật', ('unsecured',), ('unsecured',), expected='Chấp nhận cả ba thông điệp, gồm một bản phát lại.'),
        Case('Chỉ AES-GCM', ('encryption',), ('encryption',), expected='Chấp nhận cả ba thông điệp, dù đã mã hóa.'),
        Case('AES-GCM + chống phát lại', ('secured',), ('secured',), expected='Chặn phát lại và số thứ tự bị sửa; chấp nhận hai thông điệp hợp lệ.'))),
    Demo('Đóng gói và tháo gói', 'Quan sát Length, Sequence, Nonce, Ciphertext và Tag.', 'server_encapsulation.py', 'client_encapsulation.py', ('replay_utils.py', 'packet_view.py', 'demo.key'), False, (
        Case('Đóng gói và giải mã', expected='Các trường dữ liệu khớp; Server khôi phục thông điệp gốc.'),
        Case('Đóng gói + kiểm tra phát lại', client_args=('--replay',), expected='Khôi phục gói gốc; từ chối gói được gửi lại.'))),
)
DEFAULT_MESSAGE = 'Username=demo_user; Password=demo123; Message=Hello VPN'
FIXED_MESSAGE = 'Message=Hello VPN; Value=100'


def validate_files(index, root=ROOT):
    demo = DEMOS[index]
    folder = root / f'demo{index+1}'
    missing = [str(folder / f) for f in (demo.server, demo.client, *demo.files) if not (folder / f).is_file()]
    if missing:
        raise FileNotFoundError('Thiếu file:\n' + '\n'.join(missing))
    return folder


def fingerprints(text, direction):
    return re.findall(rf'{direction} key fingerprint:\s*([0-9a-fA-F]+)', text)


def responses(text):
    return re.findall(r'Server response:\s*([^\r\n]+)', text)


def assess(index, case, client, server, message):
    """Evaluate actual process logs, never infer success from exit code alone."""
    if index == 0:
        ok = f'Dữ liệu nhận được: {message}' in server and 'Server phản hồi: Đã nhận dữ liệu' in client
    elif index == 1:
        ok = f'Nội dung gốc: {message}' in server and 'Kiểm tra toàn vẹn thành công' in server and 'Server phản hồi: SUCCESS' in client
    elif index == 2:
        c2, s2 = fingerprints(client, 'C2S'), fingerprints(server, 'C2S')
        cr, sr = fingerprints(client, 'S2C'), fingerprints(server, 'S2C')
        ok = len(c2) == len(s2) == len(cr) == len(sr) == case.repeats and c2 == s2 and cr == sr and all(a != b for a,b in zip(c2,cr)) and responses(client) == ['SUCCESS'] * case.repeats and server.count('[8] Decrypted message:') == case.repeats
        if case.repeats == 2:
            ok = ok and c2[0] != c2[1] and cr[0] != cr[1]
    elif index == 3:
        if case.choice == '1':
            ok = 'Server authentication: SUCCESS' in client and 'Client authentication: SUCCESS' in server and responses(client) == ['SUCCESS'] and '[8] Decrypted message:' in server
        elif case.choice == '2':
            ok = 'Server authentication failed' in client and '[8] Decrypted message:' not in server and 'SUCCESS' not in responses(client)
        else:
            ok = 'Client authentication failed' in server and '[8] Decrypted message:' not in server and 'SUCCESS' not in responses(client)
    elif index == 4:
        secured, test = case.client_args
        if secured == 'secured' and test == 'tampered':
            ok = responses(client) == ['REJECTED'] and 'Authentication tag verification failed' in server and '[ACCEPTED] Message:' not in server
        else:
            value = 900 if test == 'tampered' else 100
            ok = responses(client) == ['ACCEPTED'] and f'[ACCEPTED] Message: Message=Hello VPN; Value={value}' in server
            if secured == 'secured':
                ok = ok and 'Integrity verified' in server
    elif index == 5:
        if case.client_args == ('secured',):
            ok = responses(client) == ['ACCEPTED','REJECTED: REPLAY','REJECTED: INVALID TAG','ACCEPTED'] and 'Replay detected' in server and 'Invalid authentication tag' in server and 'Total processed: 2' in server
        else:
            ok = responses(client) == ['ACCEPTED'] * 3 and 'Replay identical: True' in client and 'Total processed: 3' in server
    else:
        expected = ['ACCEPTED','REJECTED: REPLAY'] if case.client_args else ['ACCEPTED']
        cframes = re.findall(r'Full frame HEX:\s*([0-9a-fA-F]+)', client)
        sframes = re.findall(r'Full frame HEX:\s*([0-9a-fA-F]+)', server)
        expected_count = len(expected)
        ok = responses(client) == expected and f'Recovered plaintext: {FIXED_MESSAGE}' in server and len(cframes) == 1 and sframes == cframes * expected_count and 'Sequence accepted: 1' in server
        if case.client_args:
            ok = ok and 'Replay detected' in server
    return bool(ok)


class Runner:
    """Owns only child processes it starts. All UI events go through a queue."""
    def __init__(self, out, root=ROOT):
        self.out, self.root = out, root
        self.cancel = threading.Event()

    def log(self, side, text):
        self.out.put(('log', side, text))

    def run(self, index, case, message):
        demo = DEMOS[index]
        port = 5000 + index
        server = client = None
        readers = []
        server_lines, client_lines = [], []
        result, detail = 'LỖI', 'Chưa thực hiện'
        ready = threading.Event()
        env = dict(os.environ, PYTHONUNBUFFERED='1', PYTHONIOENCODING='utf-8')
        try:
            folder = validate_files(index, self.root)
            python = str(VENV_PYTHON) if os.access(VENV_PYTHON, os.X_OK) else sys.executable
            def start(script, args, side, lines, is_server=False):
                p = subprocess.Popen([python, '-u', str(folder / script), *args], cwd=folder,
                    stdin=subprocess.DEVNULL if is_server else subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace', env=env, bufsize=1)
                def read():
                    try:
                        for line in p.stdout:
                            lines.append(line)
                            self.log(side, line)
                            if is_server and f'127.0.0.1:{port}' in line and ('Listening' in line or 'lắng nghe' in line):
                                ready.set()
                    finally:
                        p.stdout.close()
                thread = threading.Thread(target=read, daemon=True)
                thread.start(); readers.append(thread)
                return p
            self.log('server', f'>>> {demo.server} {" ".join(case.server_args)}\n')
            server = start(demo.server, case.server_args, 'server', server_lines, True)
            deadline = time.monotonic()+8
            while not ready.wait(.05):
                if self.cancel.is_set(): raise InterruptedError('Đã dừng kiểm thử.')
                if server.poll() is not None:
                    readers[0].join(timeout=1)
                    reason = next((line.strip() for line in reversed(server_lines) if line.strip()),
                                  f'mã thoát {server.returncode}')
                    raise RuntimeError(f'Server dừng khi khởi động: {reason}')
                if time.monotonic() > deadline: raise TimeoutError('Không nhận được thông báo Server sẵn sàng.')
            self.out.put(('status', 'Server sẵn sàng · đang chạy Client'))
            for i in range(case.repeats):
                if self.cancel.is_set(): raise InterruptedError('Đã dừng kiểm thử.')
                self.log('client', f'\n>>> Phiên {i+1}: {demo.client} {" ".join(case.client_args)}\n')
                client = start(demo.client, case.client_args, 'client', client_lines)
                if demo.editable:
                    payload = (case.choice+'\n' if case.choice else '')+message+'\n'
                    try:
                        client.stdin.write(payload); client.stdin.flush()
                    except BrokenPipeError: pass
                client.stdin.close()
                deadline = time.monotonic()+40
                while client.poll() is None:
                    if self.cancel.wait(.05): raise InterruptedError('Đã dừng kiểm thử.')
                    if time.monotonic()>deadline: raise TimeoutError('Client quá thời gian chờ.')
                if client.returncode != 0: raise RuntimeError(f'Client thoát với mã {client.returncode}. Xem log.')
                readers[-1].join(timeout=1)
                client = None
            # Give the server time to log session end after the client closes.
            self.cancel.wait(.35)
            if self.cancel.is_set(): raise InterruptedError('Đã dừng kiểm thử.')
            if server.poll() is not None: raise RuntimeError('Server dừng bất thường. Xem log.')
            result = 'ĐẠT' if assess(index, case, ''.join(client_lines), ''.join(server_lines), message) else 'CHƯA ĐẠT'
            detail = 'Log khớp với kết quả mong đợi.' if result == 'ĐẠT' else 'Log chưa khớp với kết quả mong đợi. Kiểm tra hai cửa sổ log.'
        except InterruptedError as e:
            result, detail = 'ĐÃ DỪNG', str(e)
        except Exception as e:
            result, detail = 'LỖI', str(e)
            self.log('server', '\n[GUI] '+detail+'\n')
        finally:
            for proc in (client, server):
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=2)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait()
            for reader in readers: reader.join(timeout=1)
            self.out.put(('done', result, detail))


class App:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.runner = None
        self.worker = None
        self.active = None
        self.history = []
        self.closing = False
        self.index = 0
        root.title('Mini VPN Security Lab — v2')
        width = min(1120, root.winfo_screenwidth() - 40)
        height = min(740, root.winfo_screenheight() - 100)
        root.geometry(f'{width}x{height}')
        root.minsize(min(width, 880), min(height, 610))
        # Keep the platform-native theme, especially Aqua on macOS.
        # Do not override system colors: they must follow Light/Dark appearance.
        self.style = ttk.Style(root)
        if sys.platform == 'darwin' and 'aqua' in self.style.theme_names():
            self.style.theme_use('aqua')
        self.build()
        self.select_demo(0)
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.after(50, self.pump)
        root.update_idletasks()
        root.after(200, root.update_idletasks)

    def build(self):
        import tkinter.font as tkfont
        heading = tkfont.nametofont('TkDefaultFont').copy()
        heading.configure(size=17, weight='bold')
        small_heading = tkfont.nametofont('TkDefaultFont').copy()
        small_heading.configure(weight='bold')
        self.fonts = (heading, small_heading)
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill='both', expand=True)
        outer.columnconfigure(1, weight=1)
        outer.rowconfigure(2, weight=1)
        ttk.Label(outer, text='MINI VPN SECURITY LAB', font=heading).grid(row=0,column=0,columnspan=2,sticky='w')
        ttk.Label(outer, text='IT4015 — Thực nghiệm cơ chế an toàn bảo mật trong VPN').grid(row=1,column=0,columnspan=2,sticky='w',pady=(2,12))
        side=ttk.LabelFrame(outer,text='7 chức năng',padding=8)
        side.grid(row=2,column=0,sticky='ns',padx=(0,12))
        self.nav=[]
        for i,d in enumerate(DEMOS):
            b=ttk.Button(side,text=f'{i+1:02d}. {d.name}',command=lambda n=i:self.select_demo(n))
            b.pack(fill='x',pady=3);self.nav.append(b)
        ttk.Separator(side).pack(fill='x',pady=12)
        ttk.Label(side,text='127.0.0.1 / Loopback lo0').pack(anchor='w')
        ttk.Label(side,text='Tk '+str(self.root.tk.call('info','patchlevel'))).pack(anchor='w',pady=4)
        main=ttk.Frame(outer);main.grid(row=2,column=1,sticky='nsew')
        self.title=ttk.Label(main,font=heading);self.title.pack(anchor='w')
        self.goal=ttk.Label(main,wraplength=610);self.goal.pack(anchor='w',pady=(3,8))
        panel=ttk.LabelFrame(main,text='Thiết lập kiểm thử',padding=8);panel.pack(fill='x')
        panel.columnconfigure(1,weight=1)
        ttk.Label(panel,text='Trường hợp').grid(row=0,column=0,sticky='w',padx=(0,8),pady=4)
        self.case=ttk.Combobox(panel,state='readonly',width=28);self.case.grid(row=0,column=1,columnspan=3,sticky='ew',pady=4);self.case.bind('<<ComboboxSelected>>',lambda e:self.refresh_case())
        ttk.Label(panel,text='Thông điệp').grid(row=1,column=0,sticky='w',padx=(0,8),pady=4)
        self.message=tk.StringVar(value=DEFAULT_MESSAGE)
        self.entry=ttk.Entry(panel,textvariable=self.message);self.entry.grid(row=1,column=1,columnspan=3,sticky='ew',pady=4)
        ttk.Label(panel,text='Wireshark').grid(row=2,column=0,sticky='w',padx=(0,8),pady=4)
        self.filter=tk.StringVar();ttk.Entry(panel,textvariable=self.filter,state='readonly').grid(row=2,column=1,sticky='ew',pady=4)
        ttk.Button(panel,text='Sao chép',command=self.copy_filter).grid(row=2,column=2,columnspan=2,sticky='ew',padx=(6,0))
        self.run_button=ttk.Button(panel,text='Chạy kiểm thử',command=self.start);self.run_button.grid(row=3,column=0,columnspan=2,sticky='ew',pady=(8,0))
        self.stop_button=ttk.Button(panel,text='Dừng',command=self.stop,state='disabled');self.stop_button.grid(row=3,column=2,padx=(6,0),pady=(8,0))
        ttk.Button(panel,text='Lưu log',command=self.save).grid(row=3,column=3,padx=(6,0),pady=(8,0))
        self.expected=ttk.Label(main,wraplength=610);self.expected.pack(anchor='w',pady=(7,3))
        self.status=ttk.Label(main,text='Sẵn sàng',font=small_heading);self.status.pack(anchor='w',pady=(0,5))
        # Avoid Panedwindow/Notebook redraw issues on some Aqua versions.
        logs=ttk.Frame(main)
        logs.columnconfigure(0,weight=1,uniform='logs');logs.columnconfigure(1,weight=1,uniform='logs');logs.rowconfigure(0,weight=1)
        self.logs={}
        for col,(key,label) in enumerate([('client','CLIENT / DỮ LIỆU GỬI'),('server','SERVER / XỬ LÝ')]):
            frame=ttk.LabelFrame(logs,text=label,padding=4);frame.grid(row=0,column=col,sticky='nsew',padx=(0,4) if col==0 else (4,0))
            text=tk.Text(frame,wrap='char',font='TkFixedFont',padx=6,pady=6,width=24,height=9)
            scroll=ttk.Scrollbar(frame,orient='vertical',command=text.yview);text.configure(yscrollcommand=scroll.set);scroll.pack(side='right',fill='y');text.pack(side='left',fill='both',expand=True)
            text.insert('1.0','Chưa chạy kiểm thử.\n');text.configure(state='disabled');self.logs[key]=text
            # On Aqua use system colors for text, including log entries.
            if sys.platform != 'darwin':
                text.tag_configure('ok',foreground='#176b3a');text.tag_configure('bad',foreground='#a12626')
            text.tag_configure('info')
        footer=ttk.Frame(main)
        ttk.Button(footer,text='Kết quả kiểm thử',command=self.show_history).pack(side='right')
        self.count=ttk.Label(footer,text='0 lần kiểm thử');self.count.pack(side='left')
        ttk.Label(main,text='Bắt gói trên lo0 trước khi chạy. ĐẠT = log khớp kỳ vọng.',wraplength=610).pack(side='bottom',anchor='w',pady=(3,0))

        footer.pack(side='bottom',fill='x',pady=(6,0))
        logs.pack(fill='both',expand=True)

        def wrap_labels(event):
            for label in (self.goal, self.expected, self.status):
                label.configure(wraplength=max(200, event.width - 4))
        main.bind('<Configure>', wrap_labels)

    def show_history(self):
        win=tk.Toplevel(self.root);win.title('Kết quả kiểm thử');win.geometry('710x360')
        frame=ttk.Frame(win,padding=10);frame.pack(fill='both',expand=True)
        tree=ttk.Treeview(frame,columns=('demo','case','result'),show='headings')
        for col,label,width in [('demo','Demo',80),('case','Trường hợp',360),('result','Kết quả',120)]:
            tree.heading(col,text=label);tree.column(col,width=width,anchor='w')
        for h in self.history:tree.insert('', 'end',values=(f"Demo {h['demo']}",h['case'],h['result']))
        sb=ttk.Scrollbar(frame,orient='vertical',command=tree.yview);tree.configure(yscrollcommand=sb.set);sb.pack(side='right',fill='y');tree.pack(fill='both',expand=True)

    def select_demo(self,i):
        if self.worker is not None: return
        if self.active and self.index != i:
            for widget in self.logs.values():
                widget.configure(state='normal')
                widget.delete('1.0', 'end')
                widget.insert('1.0', 'Chưa chạy kiểm thử.\n')
                widget.configure(state='disabled')
        self.index=i;d=DEMOS[i]
        for j,b in enumerate(self.nav):b.state(['selected'] if j==i else ['!selected'])
        self.title.configure(text=f'Demo {i+1} · {d.name}')
        self.goal.configure(text=d.goal)
        self.case.configure(values=[c.name for c in d.cases]);self.case.current(0)
        self.entry.configure(state='normal')
        self.message.set(DEFAULT_MESSAGE if i<2 else 'Hello VPN - Key Exchange Test' if i==2 else 'Hello VPN - Authentication Test' if i==3 else FIXED_MESSAGE)
        if not d.editable:self.entry.configure(state='readonly')
        self.filter.set(f'tcp.port == {5000+i} && tcp.len > 0')
        self.refresh_case()
        self.status.configure(text='Sẵn sàng')

    def refresh_case(self):
        pos=self.case.current()
        if pos>=0:self.expected.configure(text='Kỳ vọng: '+DEMOS[self.index].cases[pos].expected)

    def copy_filter(self):
        self.root.clipboard_clear();self.root.clipboard_append(self.filter.get())

    def append(self,side,line):
        widget=self.logs[side];widget.configure(state='normal')
        upper=line.upper()
        tag='bad' if any(x in upper for x in ('REJECTED','FAILED','TRACEBACK','[ERROR]')) else 'ok' if any(x in upper for x in ('[OK]','ACCEPTED','SUCCESS')) else 'info'
        widget.insert('end',line,tag);widget.see('end');widget.configure(state='disabled')

    def start(self):
        if self.worker is not None:return
        d=DEMOS[self.index];case=d.cases[self.case.current()];msg=self.message.get()
        if d.editable and (not msg.strip() or '\n' in msg or '\r' in msg):
            messagebox.showwarning('Thông điệp','Nhập một dòng thông điệp không rỗng.');return
        try:validate_files(self.index)
        except FileNotFoundError as e:messagebox.showerror('Thiếu file demo',str(e));return
        for widget in self.logs.values():widget.configure(state='normal');widget.delete('1.0','end');widget.configure(state='disabled')
        self.active=(self.index,case,msg,time.strftime('%Y-%m-%d %H:%M:%S'))
        self.status.configure(text='Đang khởi động Server…')
        self.run_button.configure(state='disabled');self.stop_button.configure(state='normal');self.case.configure(state='disabled');self.entry.configure(state='disabled')
        for b in self.nav:b.configure(state='disabled')
        self.runner=Runner(self.events);self.worker=threading.Thread(target=self.runner.run,args=(self.index,case,msg),daemon=True);self.worker.start()

    def stop(self):
        if self.runner:self.runner.cancel.set();self.status.configure(text='Đang dừng…')

    def pump(self):
        try:
            while True:
                event=self.events.get_nowait();kind=event[0]
                if kind=='log':self.append(event[1],event[2])
                elif kind=='status':self.status.configure(text=event[1])
                elif kind=='done':
                    result,detail=event[1:];index,case,msg,stamp=self.active
                    self.status.configure(text=f'{result} — {detail.splitlines()[0]}')
                    record={'stamp':stamp,'demo':index+1,'case':case.name,'message':msg,'result':result,'detail':detail,'client':self.logs['client'].get('1.0','end-1c'),'server':self.logs['server'].get('1.0','end-1c')}
                    self.history.append(record);self.count.configure(text=f'{len(self.history)} lần kiểm thử · {sum(h["result"]=="ĐẠT" for h in self.history)} đạt')
                    self.worker=None;self.runner=None
                    self.run_button.configure(state='normal');self.stop_button.configure(state='disabled');self.case.configure(state='readonly');self.entry.configure(state='normal' if DEMOS[index].editable else 'readonly')
                    for b in self.nav:
                        b.configure(state='normal')
        except queue.Empty:pass
        if self.closing and self.worker is None:self.root.destroy();return
        self.root.after(50,self.pump)

    def save(self):
        if not self.history:
            messagebox.showinfo('Lưu log','Chưa có kết quả kiểm thử hoàn tất.');return
        path=filedialog.asksaveasfilename(defaultextension='.txt',initialfile='vpn_lab_results.txt',filetypes=[('Text file','*.txt')])
        if not path:return
        try:
            with open(path,'w',encoding='utf-8') as f:
                for h in self.history:
                    f.write(f"\n{'='*60}\n{h['stamp']} | Demo {h['demo']} | {h['case']} | {h['result']}\n{h['detail']}\n\nCLIENT\n{h['client']}\n\nSERVER\n{h['server']}\n")
            messagebox.showinfo('Lưu log','Đã lưu nhật ký các lần kiểm thử.')
        except OSError as e:messagebox.showerror('Lưu log',str(e))

    def close(self):
        self.closing=True
        if self.runner:self.runner.cancel.set()
        else:self.root.destroy()


def main():
    select_gui_python()
    root = tk.Tk()
    App(root)
    root.mainloop()

if __name__=='__main__':main()
