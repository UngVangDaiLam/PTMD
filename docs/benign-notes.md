# Ghi chú bộ gói PyPI sạch (`data/benign/`)

- **Người phụ trách:** Phan Bảo (Giai đoạn 1 & 2)
- **Tổng số gói:** 28 gói `.tar.gz` tải bằng `python -m scripts.fetch_sdist --out data/benign <tên>` (tải trực tiếp sdist từ PyPI JSON API và kiểm tra SHA-256, không chạy `setup.py`; không dùng `pip download --no-binary :all:`).
  *(Ghi chú: bộ 25 gói sạch chính thức của nhóm trong `data/benign_list.txt` cũng tải bằng `python -m scripts.fetch_sdist --from-file data/benign_list.txt --out data/benign`.)*
- **Mục đích chọn:** Tập trung vào các gói sạch kích thước nhỏ/vừa nhưng có đặc điểm dễ gây báo nhầm (*false positive*) tương tự gói độc: `setup.py` tuỳ biến (`cmdclass`), đọc biến môi trường (`os.environ`), gọi HTTP/socket/proxy, đọc kho credential/file cấu hình (`.pypirc`, `.env`, keyring), hoặc dùng `subprocess`/`ctypes`.
- **Lưu ý bàn giao:** File `.tar.gz` bị `.gitignore` chặn nên không đẩy lên Git; cần gửi trực tiếp 28 file trong `data/benign/` cho Trần Bảo đưa vào VM. Các file đáp án `data/ground_truth/<id>.json` đã được tạo tương ứng để commit lên repo.

| STT | Tên gói | Phiên bản | File nén | Kích thước (KB) | Nhóm | Lý do chọn |
|---:|---|---|---|---:|---|---|
| 1 | `certifi` | `2026.11.20` | `certifi-2026.11.20.tar.gz` | 125.9 | Nhóm C (Mạng/SSL) | Gói cực nhỏ; quản lý và đọc đường dẫn chứng chỉ SSL hệ thống. |
| 2 | `charset_normalizer` | `3.5.3` | `charset_normalizer-3.5.3.tar.gz` | 184.9 | Nhóm A (Build/Cấu hình) | Gói nhỏ; có cấu hình build/kiểm tra môi trường. |
| 3 | `click` | `8.5.1` | `click-8.5.1.tar.gz` | 389.8 | Nhóm B (Biến môi trường) | Đọc biến môi trường (`LANG`, `LC_ALL`...) và xử lý dòng lệnh. |
| 4 | `colorama` | `0.4.6` | `colorama-0.4.6.tar.gz` | 27.0 | Nhóm B (Biến môi trường/WinAPI) | Gói rất nhỏ; đọc `os.environ` và gọi Win32 API qua `ctypes` trên Windows. |
| 5 | `filelock` | `4.4.2` | `filelock-4.4.2.tar.gz` | 744.9 | Nhóm B (Hệ thống tệp) | Gói nhỏ; tạo/khoá file tạm và kiểm tra quyền hệ điều hành. |
| 6 | `httplib2` | `0.32.1` | `httplib2-0.32.1.tar.gz` | 249.0 | Nhóm C (HTTP/Socket) | Gói HTTP nhỏ; tự mở socket và đọc biến môi trường proxy. |
| 7 | `httpx` | `0.29.0` | `httpx-0.29.0.tar.gz` | 138.3 | Nhóm C (HTTP/Proxy) | Client HTTP; đọc biến môi trường proxy/SSL (`HTTP_PROXY`, `SSL_CERT_FILE`...). |
| 8 | `keyring` | `25.7.0` | `keyring-25.7.0.tar.gz` | 62.0 | Nhóm B (Credential store) | Truy cập kho lưu mật khẩu/credential của hệ điều hành (API dễ nhầm với stealer). |
| 9 | `markupsafe` | `3.0.4` | `markupsafe-3.0.4.tar.gz` | 150.2 | Nhóm A (setup.py tuỳ biến) | Gói nhỏ; `setup.py` có `cmdclass` tuỳ biến (`build_ext`). |
| 10 | `msgpack` | `1.2.4` | `msgpack-1.2.4.tar.gz` | 193.1 | Nhóm A (setup.py tuỳ biến) | Gói nhỏ; `setup.py` kiểm tra nền tảng/biến môi trường khi build. |
| 11 | `pkginfo` | `2.0` | `pkginfo-2.0.tar.gz` | 438.7 | Nhóm D (Metadata) | Gói nhỏ; đọc và phân tích metadata của các gói Python. |
| 12 | `platformdirs` | `4.14.10` | `platformdirs-4.14.10.tar.gz` | 86.5 | Nhóm B (Biến môi trường/OS) | Gói rất nhỏ; đọc `os.environ` (`APPDATA`, `XDG_CONFIG_HOME`, `USERPROFILE`...) và đường dẫn hệ thống. |
| 13 | `psutil` | `7.2.2` | `psutil-7.2.2.tar.gz` | 482.2 | Nhóm A (setup.py/Hệ thống) | `setup.py` tuỳ biến kiểm tra OS/env; đọc thông tin process, mạng, người dùng (dễ nhầm trinh sát máy). |
| 14 | `ptyprocess` | `0.7.0` | `ptyprocess-0.7.0.tar.gz` | 69.1 | Nhóm D (Subprocess/PTY) | Gói rất nhỏ; tạo pseudo-terminal (`pty`) và chạy tiến trình con. |
| 15 | `pyperclip` | `1.11.0` | `pyperclip-1.11.0.tar.gz` | 11.9 | Nhóm D (Clipboard/WinAPI) | Gói cực nhỏ; đọc/ghi clipboard bằng `ctypes`/`subprocess` (hành vi giống clipper/stealer). |
| 16 | `PySocks` | `1.7.1` | `PySocks-1.7.1.tar.gz` | 277.8 | Nhóm C (Socket/Proxy) | Gói cực nhỏ; tạo kết nối socket qua SOCKS proxy. |
| 17 | `python_dotenv` | `1.2.4` | `python_dotenv-1.2.4.tar.gz` | 59.4 | Nhóm B (Biến môi trường) | Gói rất nhỏ; đọc file `.env` và nạp vào `os.environ`. |
| 18 | `requests` | `2.34.2` | `requests-2.34.2.tar.gz` | 139.5 | Nhóm C (HTTP/Proxy/Netrc) | Gọi HTTP, tự đọc biến môi trường proxy và `.netrc`. |
| 19 | `requests-oauthlib` | `2.0.0` | `requests-oauthlib-2.0.0.tar.gz` | 54.3 | Nhóm C (HTTP/Token) | Gói nhỏ; trao đổi OAuth token qua HTTP. |
| 20 | `requests-toolbelt` | `1.0.0` | `requests-toolbelt-1.0.0.tar.gz` | 202.0 | Nhóm C (HTTP/Upload) | Gói nhỏ; gửi multipart/stream dữ liệu qua HTTP. |
| 21 | `sh` | `2.4.0` | `sh-2.4.0.tar.gz` | 133.7 | Nhóm D (Subprocess/Shell) | Gói nhỏ; bọc `subprocess` để gọi trực tiếp các lệnh shell hệ thống. |
| 22 | `simplejson` | `4.3.0` | `simplejson-4.3.0.tar.gz` | 130.1 | Nhóm A (setup.py tuỳ biến) | Gói nhỏ; `setup.py` có `cmdclass` (`build_ext`) tuỳ biến. |
| 23 | `termcolor` | `3.4.0` | `termcolor-3.4.0.tar.gz` | 21.4 | Nhóm B (Biến môi trường) | Gói cực nhỏ; đọc biến môi trường (`NO_COLOR`, `FORCE_COLOR`, `ANSI_COLORS_DISABLED`). |
| 24 | `twine` | `7.0.0` | `twine-7.0.0.tar.gz` | 210.0 | Nhóm B (Credential/HTTP) | Đọc `.pypirc` (trùng regex credential), đọc biến môi trường token và gửi HTTP POST lên PyPI. |
| 25 | `urllib3` | `2.8.0` | `urllib3-2.8.0.tar.gz` | 448.2 | Nhóm C (HTTP/Socket) | Mở socket/SSL, xử lý HTTP và đọc cấu hình proxy từ biến môi trường. |
| 26 | `validators` | `0.36.0` | `validators-0.36.0.tar.gz` | 77.4 | Nhóm D (Regex/IOC) | Gói nhỏ; chứa nhiều regex URL, IP, domain, email. |
| 27 | `websocket_client` | `1.9.2` | `websocket_client-1.9.2.tar.gz` | 82.1 | Nhóm C (Socket/Proxy) | Gói nhỏ; mở kết nối WebSocket và đọc cấu hình proxy env. |
| 28 | `wrapt` | `2.5.2` | `wrapt-2.5.2.tar.gz` | 181.7 | Nhóm A (setup.py tuỳ biến) | Gói nhỏ; `setup.py` có `cmdclass` và đọc biến môi trường khi build. |
