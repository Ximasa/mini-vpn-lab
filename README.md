# Mini VPN Lab

Bảy bài thực hành trên localhost về truyền dữ liệu, mã hóa AES-GCM, trao đổi khóa, xác thực, tính toàn vẹn, chống phát lại và đóng gói. Giao diện Tkinter hỗ trợ 16 trường hợp kiểm thử.

## Chạy trên macOS hoặc Linux

Dùng Python 3.11 có Tkinter và Tk 8.6 trở lên.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python setup_keys.py
python gui_v2.py
```

Chọn demo và trường hợp, sau đó bấm **Chạy kiểm thử**. Các demo dùng cổng TCP 5000–5006 trên 127.0.0.1.

Khóa được tạo riêng trên máy. Chạy lại `setup_keys.py` chỉ tạo khóa còn thiếu. Không đưa tệp `.key` lên GitHub.
