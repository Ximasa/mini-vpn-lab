# Mini VPN Security Lab

Thực nghiệm cho đề tài **Cơ chế an toàn bảo mật trong các giao thức VPN**. Dự án dùng Python, TCP Socket và các thuật toán mật mã thực tế để minh họa cách dữ liệu được bảo vệ khi truyền qua mạng, với giao diện Tkinter bằng tiếng Việt.

**Khuyến nghị:** dùng **`gui_v5.py`** khi thuyết trình hoặc cần trực tiếp đóng vai kẻ tấn công. Các bản v2–v4 được giữ lại để đối chiếu quá trình phát triển và phục vụ các bài thực hành khác nhau.

> Đây là phòng lab giáo dục trên localhost (`127.0.0.1`), không phải phần mềm VPN hoàn chỉnh, không định tuyến lưu lượng IP và không thực hiện giao dịch tài chính thật. Chỉ sử dụng dữ liệu và khóa mẫu.

## 1. So sánh các phiên bản giao diện

| Tiêu chí | GUI v2 | GUI v3 | GUI v4 | GUI v5 (khuyến nghị) |
| --- | --- | --- | --- | --- |
| File chạy | [gui_v2.py](gui_v2.py) | [gui_v3.py](gui_v3.py) | [gui_v4.py](gui_v4.py) | [gui_v5.py](gui_v5.py) |
| Phạm vi | 7 demo, 16 trường hợp kiểm thử | 5 cơ chế bảo mật | 5 cơ chế bảo mật | 5 cơ chế bảo mật |
| Bố cục | Menu demo, cấu hình ca kiểm thử, log Client/Server và kết quả | Hai kịch bản đối chiếu; màn hình luồng xử lý và góc nhìn kẻ tấn công | Sơ đồ Người gửi → dữ liệu → Máy chủ, nhánh kẻ tấn công trên cùng giao diện | Ba cửa sổ riêng: Client, Server, Attacker Console |
| Cách chạy | Chọn ca rồi chạy tự động các script Client/Server | Chạy thực nghiệm, quan sát trực quan kết quả hai kịch bản | Thao tác từng bước theo trình tự 6 bước | Tự mở Server, kết nối Client, bắt gói, thao tác tấn công và nhận phản hồi |
| Vai trò người học | Người kiểm thử, đọc log | Quan sát và so sánh bằng chứng | Điều khiển quá trình truyền và tấn công | Trực tiếp nhập dữ liệu, đóng vai kẻ tấn công và kiểm tra ở Server |
| Khóa và dữ liệu | Khóa được tạo bằng `setup_keys.py`; cấu hình ca kiểm thử | Khóa được tạo trong chương trình; hiển thị bằng chứng mật mã | Có trường nhập khóa ở hai đầu và khóa thử của attacker theo từng demo | Nhập khóa/danh tính/nội dung riêng ở từng cửa sổ; attacker chỉ thao tác trên dữ liệu đã bắt |
| Góc nhìn attacker | Chủ yếu xem log và bắt gói bằng Wireshark | Màn hình kẻ tấn công riêng để quan sát payload | Khu vực attacker ngay trong sơ đồ; chủ động bắt, thử khóa, sửa hoặc phát lại | Bảng gói tin, payload từng gói, HEX/Base64, nút tấn công tùy cơ chế |
| So sánh bảo vệ | Chọn trường hợp kiểm thử | Hai tình huống được đặt cạnh nhau | Đổi chế độ bảo vệ và làm từng bước | Nút **Không bảo vệ / Có bảo vệ** ngay trên Attacker Console; đổi chế độ bắt đầu phiên mới |
| Kết quả phía Server | Log và đánh giá kết quả kiểm thử | Hiển thị kết quả theo kịch bản | Kiểm tra, phản hồi ở bước 5–6 | Cửa sổ Server riêng kiểm tra và quyết định; Client và Attacker thấy phản hồi |
| Điểm khác biệt kỹ thuật | Dùng các script trong `demo1/`–`demo7/`; toàn vẹn bằng AES-GCM | Toàn vẹn bằng AES-GCM; so sánh hai phiên trao đổi khóa có xác thực | Toàn vẹn riêng bằng HMAC-SHA256; phân tách 6 bước | Kế thừa v4, bổ sung quy trình lắng nghe/kết nối, bảng bắt gói và thao tác độc lập theo vai trò |
| Phù hợp với | Thực hành kỹ thuật, Wireshark, kiểm thử các script | Giải thích nhanh, so sánh trực quan | Trình bày nguyên lý theo từng bước | Demo trực tiếp cho cả người không chuyên |

### Hình ảnh giao diện

**v3 — Luồng xử lý và góc nhìn kẻ tấn công**

| Luồng xử lý | Góc nhìn kẻ tấn công |
| --- | --- |
| ![GUI v3 - luồng xử lý](docs/preview_gui_v3_luong_xu_ly.png) | ![GUI v3 - kẻ tấn công](docs/preview_gui_v3_ke_tan_cong.png) |

**v4 — Quy trình từng bước**

![GUI v4 - 6 bước](docs/preview_gui_v4_6_buoc.png)

**v5 — Màn hình thực hành theo vai trò**

| Không bảo vệ | Có bảo vệ |
| --- | --- |
| ![GUI v5 - không bảo vệ](docs/preview_gui_v5_khong_bao_ve.png) | ![GUI v5 - có bảo vệ](docs/preview_gui_v5_co_bao_ve.png) |

## 2. Năm cơ chế bảo mật (v3–v5)

| Cơ chế | Minh họa trong v5 | Không bảo vệ | Có bảo vệ |
| --- | --- | --- | --- |
| Mã hóa | AES-256-GCM | Attacker đọc trực tiếp bản rõ. | Attacker thấy bản mã; Server giải mã nếu có đúng khóa. |
| Xác thực | Khóa chia sẻ trước (PSK) + HMAC-SHA256 và thử thách | Server dựa vào danh tính tự khai; kẻ giả mạo có thể được chấp nhận. | Server kiểm tra bằng chứng có khóa; khóa sai bị từ chối. |
| Trao đổi khóa | X25519 + HKDF-SHA256 | Khóa được gửi trực tiếp; attacker có thể lấy khóa và giải mã. | Hai bên tự tạo cùng khóa phiên; dữ liệu trao đổi công khai không chứa khóa phiên. |
| Toàn vẹn | HMAC-SHA256 | Sửa số tiền từ 100.000đ thành 900.000đ có thể được Server chấp nhận. | Server tính lại HMAC từ nội dung thực nhận; dữ liệu sửa mà không có HMAC hợp lệ bị từ chối. |
| Chống phát lại | AES-GCM, số thứ tự được xác thực, lưu số đã nhận | Dù đã mã hóa, gói hợp lệ bị gửi lại vẫn có thể được xử lý hai lần. | Server từ chối gói trùng số thứ tự; yêu cầu gốc chỉ được xử lý một lần. |

Các cơ chế được minh họa riêng để dễ hiểu. HMAC không mã hóa nội dung; trao đổi khóa X25519 ở v4/v5 minh họa bí mật chung trước nghe lén thụ động, chưa phải bắt tay có xác thực đầy đủ chống MITM. AES-GCM không tự chống phát lại. Nếu khóa bí mật bị lộ, người có khóa có thể vượt qua các kiểm tra tương ứng. Số tiền, danh tính và khóa `VPN123` là ví dụ thử nghiệm, không dùng cho hệ thống thực tế.

## 3. Công nghệ và yêu cầu

| Công nghệ | Mục đích |
| --- | --- |
| Python | Ngôn ngữ lập trình (khuyến nghị Python 3.12, tối thiểu 3.10 cho v3–v5) |
| Tkinter / Tcl-Tk 8.6 trở lên | Giao diện đồ họa; cần môi trường desktop có màn hình |
| Socket TCP | Kết nối và truyền dữ liệu thực qua localhost |
| `cryptography` | AES-GCM, X25519, HKDF, PBKDF2; HMAC từ thư viện chuẩn Python |
| Wireshark (tùy chọn) | Bắt và phân tích lưu lượng thật trên loopback |
| Git (tùy chọn) | Tải và cập nhật mã nguồn |

## 4. Cài đặt và chạy

Có thể dùng Git để tải repository hoặc tải **Code → Download ZIP** trên GitHub rồi giải nén. Mở Terminal/PowerShell tại thư mục chứa `gui_v5.py` và `requirements.txt`. Các bước dưới đây giả sử dùng Git và bắt đầu từ thư mục muốn chứa dự án.

### 4.1. macOS

1. Cài Python 3.12 từ [python.org/downloads/macos](https://www.python.org/downloads/macos/) (bản cài có Tkinter). Không cần Homebrew. Nếu chưa có Git, có thể dùng `xcode-select --install`, hoặc tải ZIP.
2. Mở Terminal, chạy:

```bash
git clone https://github.com/Ximasa/mini-vpn-lab.git
cd mini-vpn-lab

python3.12 --version
python3.12 -m tkinter
```

Đóng cửa sổ kiểm tra Tkinter rồi thực hiện:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python setup_keys.py
python gui_v5.py
```

Nếu đã cài Homebrew, có thể dùng `brew install python@3.12 python-tk@3.12` thay cho bước cài Python từ python.org. Nếu xuất hiện cảnh báo **The system version of Tk is deprecated** hoặc GUI không mở, kiểm tra `python3.12 -m tkinter` bằng Python mới; tạo lại môi trường ảo bằng đúng trình thông dịch đó thay vì Python hệ thống cũ.

### 4.2. Linux (Ubuntu / Debian)

Mở Terminal. Cài Python, Tkinter và Git:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-tk

git clone https://github.com/Ximasa/mini-vpn-lab.git
cd mini-vpn-lab
python3 --version
python3 -m tkinter
```

Đảm bảo Python từ 3.10 trở lên. Đóng cửa sổ Tkinter, sau đó chạy:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python setup_keys.py
python gui_v5.py
```

Trên Fedora, thay lệnh cài gói bằng `sudo dnf install git python3 python3-tkinter`. Trên Linux cần một phiên desktop (X11/Wayland); terminal SSH/headless không tự hiển thị cửa sổ Tkinter.

### 4.3. Windows 10/11 (PowerShell)

1. Cài Python 3.12 từ [python.org/downloads/windows](https://www.python.org/downloads/windows/). Với trình cài đặt Python truyền thống, bật **Add python.exe to PATH** và giữ tùy chọn **Tcl/Tk and IDLE**.
2. Cài [Git for Windows](https://git-scm.com/download/win) hoặc tải ZIP.
3. Mở PowerShell và chạy:

```powershell
git clone https://github.com/Ximasa/mini-vpn-lab.git
cd mini-vpn-lab

py -3.12 --version
py -3.12 -m tkinter
```

Đóng cửa sổ Tkinter. Tạo môi trường ảo và gọi trực tiếp Python trong môi trường này (không cần sửa Execution Policy):

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe setup_keys.py
.\.venv\Scripts\python.exe gui_v5.py
```

Nếu không có lệnh `py` nhưng `python --version` hiển thị Python 3.12, dùng `python -m venv .venv` thay thế.

### 4.4. Chạy các phiên bản khác

Sau khi cài đặt ở trên, chọn **một** phiên bản muốn mở (đóng phiên bản đang chạy trước khi chuyển sang bản khác):

| Phiên bản | macOS / Linux (đã kích hoạt .venv) | Windows PowerShell |
| --- | --- | --- |
| v2 | `python gui_v2.py` | `.\.venv\Scripts\python.exe gui_v2.py` |
| v3 | `python gui_v3.py` | `.\.venv\Scripts\python.exe gui_v3.py` |
| v4 | `python gui_v4.py` | `.\.venv\Scripts\python.exe gui_v4.py` |
| v5 | `python gui_v5.py` | `.\.venv\Scripts\python.exe gui_v5.py` |

`setup_keys.py` tạo các khóa còn thiếu cho v2 và các script gốc, không ghi đè khóa đã có. v3–v5 tự thiết lập khóa mẫu trong phiên chạy, không phụ thuộc các file `*.key`. Các file khóa không được đưa lên GitHub.

### 4.5. Mở lại dự án đã cài

Không cần cài lại thư viện sau mỗi lần chạy. Mở Terminal/PowerShell tại thư mục dự án:

**macOS / Linux**

```bash
source .venv/bin/activate
python gui_v5.py
```

**Windows**

```powershell
.\.venv\Scripts\python.exe gui_v5.py
```

Để cập nhật mã nguồn từ GitHub, chạy `git pull` trong thư mục đã clone.

## 5. Hướng dẫn demo v5

Chương trình mở ba cửa sổ. Nếu một cửa sổ bị ẩn, dùng nút **Client**, **Server** hoặc **Xếp cửa sổ** ở Attacker Console.

```mermaid
flowchart LR
    C["CLIENT<br/>Nhập dữ liệu và khóa"] --> R["Relay<br/>Dữ liệu đang truyền"]
    R --> S["SERVER<br/>Kiểm tra, giải mã"]
    R --> A["ATTACKER CONSOLE<br/>Bắt gói và thao tác"]
    A --> R
    S -. Phản hồi .-> C
```

1. **Attacker:** chọn một trong năm cơ chế và chế độ **Không bảo vệ** hoặc **Có bảo vệ**.
2. **Server:** nhập thông tin cần kiểm tra (nếu có), để port bằng `0` để tự chọn cổng trống, bấm **Lắng nghe**.
3. **Client:** IP mặc định `127.0.0.1`, cổng được điền tự động theo Server. Bấm **Kết nối**.
4. **Attacker:** bấm **Bắt gói tin**. Client nhập thông tin, khóa mẫu ở cả hai đầu nếu cần, rồi bấm nút gửi tương ứng với cơ chế.
5. **Attacker:** chọn gói dữ liệu Client → Relay để xem chính những byte đã truyền qua mạng; nút **HEX / Base64** xem biểu diễn thô. Thực hiện thao tác ở bảng dưới.
6. **Server:** bấm **Kiểm tra & phản hồi** (hoặc **Giải mã & phản hồi**). Xem quyết định ở Server, phản hồi ở Client và Attacker Console.
7. Đổi chế độ bảo vệ hoặc bấm **Phiên mới**, rồi lặp lại cùng dữ liệu để so sánh.

| Demo | Thao tác ở Attacker | Bằng chứng cần quan sát |
| --- | --- | --- |
| Mã hóa | **Đọc bản rõ** hoặc nhập khóa thử rồi **Thử giải mã**; **Chuyển gói đến Server**. | Payload, kết quả giải mã của attacker, nội dung Server đọc được. |
| Xác thực | Nhập danh tính giả; nếu có bảo vệ, thử khóa sai. Bấm **Giả mạo & gửi**. | Bằng chứng HMAC và quyết định chấp nhận/từ chối của Server. |
| Trao đổi khóa | Khi không bảo vệ bấm **Dùng khóa bắt được**; khi có bảo vệ bấm **Tạo khóa thử**. **Thử giải mã**, rồi **Chuyển gói đến Server**. | Khóa trên đường truyền, khóa công khai, khóa phiên tại hai đầu và việc giải mã. |
| Toàn vẹn | Sửa số tiền, ví dụ 900000, bấm **Sửa & gửi**. | HMAC gửi kèm và HMAC Server tính lại; kết quả kiểm tra dữ liệu sửa. |
| Chống phát lại | **Chuyển gói gốc** → Server kiểm tra lần đầu → chọn lại gói Client → Relay → **Gửi lại gói đã chọn** → Server kiểm tra lần hai. | Số thứ tự, kết quả từng lần và số yêu cầu được xử lý. |

Muốn gửi một gói hợp lệ không tấn công, chọn **Chuyển gói đến Server** thay cho thao tác tấn công (riêng chống phát lại chuyển gói gốc trước). Có thể thử khóa đúng/sai để thấy rõ tác dụng của khóa bảo mật.

## 6. Cấu trúc mã nguồn và các demo gốc

```text
mini-vpn-lab/
├── demo1/       # Nghe lén bản rõ
├── demo2/       # Mã hóa / giải mã AES-GCM
├── demo3/       # Trao đổi khóa X25519 + HKDF
├── demo4/       # Xác thực danh tính PSK + HMAC
├── demo5/       # Sửa đổi dữ liệu / toàn vẹn AES-GCM
├── demo6/       # Chống phát lại
├── demo7/       # Đóng gói / tháo gói
├── docs/        # Ảnh minh họa các giao diện
├── gui_v2.py    # Launcher của 7 demo, 16 ca kiểm thử
├── gui_v3.py    # So sánh trực quan hai tình huống
├── gui_v4.py    # Sơ đồ tương tác theo 6 bước
├── gui_v5.py    # Ba cửa sổ theo vai trò
├── setup_keys.py
├── requirements.txt
└── README.md
```

Các demo gốc có thể chạy qua v2 (chương trình khởi động Server và Client tự động), hoặc chạy các script tương ứng trong từng thư mục bằng hai terminal. v2 dùng TCP 5000–5006; v3 thường dùng cổng 5060 và các cổng relay; v4/v5 có thể dùng cổng tự chọn.

## 7. Kiểm thử và Wireshark

### Kiểm thử tự động

Không cần mở giao diện khi chạy `--self-test` (vẫn cần cài Tkinter để import module). 

**macOS / Linux**

```bash
python gui_v3.py --self-test
python gui_v4.py --self-test
python gui_v5.py --self-test
```

**Windows**

```powershell
.\.venv\Scripts\python.exe gui_v3.py --self-test
.\.venv\Scripts\python.exe gui_v4.py --self-test
.\.venv\Scripts\python.exe gui_v5.py --self-test
```

v3–v5 đều có 10 tình huống chính trong 5 cơ chế; v4/v5 còn có các đối chứng khóa đúng/sai và HMAC. v2 có 16 ca kiểm thử chọn từ menu giao diện.

### Bắt gói tin bằng Wireshark (tùy chọn)

- macOS: chọn loopback `lo0`.
- Linux: chọn loopback `lo`.
- Windows: cài Wireshark cùng Npcap, chọn giao diện loopback (thường có tên **Adapter for loopback traffic capture**).
- Dùng bộ lọc hiển thị `tcp.port == 5000` cho demo1, thay số cổng tương ứng với demo khác. Với v4/v5, dùng cổng Server hoặc relay được hiển thị trong giao diện.
- So sánh dữ liệu bản rõ/bản mã trong gói TCP; v5 đã có bảng payload bắt từ relay nội bộ, không bắt buộc cài Wireshark.

### Lỗi thường gặp

| Hiện tượng | Cách xử lý |
| --- | --- |
| `ModuleNotFoundError: No module named 'cryptography'` | Cài `requirements.txt` bằng đúng Python trong .venv. |
| `ModuleNotFoundError: No module named '_tkinter'` hoặc Tk quá cũ | Cài Python có Tcl/Tk mới hoặc gói Tkinter của hệ điều hành; kiểm tra bằng `python -m tkinter`. |
| `Address already in use` | Đóng Server/demo cũ đang chiếm cổng; ở v5 để port `0` cho Server tự chọn. |
| Thiếu file khóa ở các demo gốc / v2 | Chạy `python setup_keys.py` tại thư mục gốc của dự án. |
| Không thấy cửa sổ Client hoặc Server ở v5 | Dùng nút **Client**, **Server**, **Xếp cửa sổ** trong Attacker Console. |
| Nút tấn công bị vô hiệu hóa | Đảm bảo Server đã lắng nghe, Client đã kết nối và gửi dữ liệu; bật bắt gói, chọn gói Client → Relay; riêng replay xử lý gói gốc trước. |

## 8. Giới hạn

Đây là mô hình học tập cho từng cơ chế, truyền gói TCP thực và sử dụng thuật toán mật mã thật. Các phiên bản không triển khai đầy đủ IPsec, OpenVPN, WireGuard, hạ tầng PKI, định tuyến IP hoặc bảo vệ DoS/DDoS. Attacker Console là relay do chính lab kiểm soát trên localhost, không phải công cụ nghe lén mạng bên ngoài. Không sử dụng khóa mẫu hoặc mô hình giao thức này để bảo vệ dữ liệu thực tế.

Kết quả kiểm thử tự động v3–v5 đã được chạy thành công với Python 3.12 trên Linux. Các bước cài đặt macOS/Windows được cung cấp để triển khai; chưa xác nhận chạy lại toàn bộ GUI trên hai hệ điều hành này trong lần cập nhật repository.
