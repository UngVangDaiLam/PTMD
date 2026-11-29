# Hướng dẫn lấy API key cho `hash_lookup`

`hash_lookup` tra hash SHA-256 và tên gói trên các dịch vụ dưới đây. Chỉ **chuỗi hash** và **tên gói**
được gửi đi, không bao giờ gửi file (ràng buộc mục 2 trong `CLAUDE.md`).

| Dịch vụ | Cần key? | Biến trong `.env` | Dùng để làm gì |
|---|---|---|---|
| VirusTotal | Có (miễn phí) | `VT_API_KEY` | Số engine báo độc, nhãn đề xuất, ngày thấy lần đầu |
| AlienVault OTX | Có (miễn phí) | `OTX_API_KEY` | Pulse cộng đồng: họ mã độc, kỹ thuật ATT&CK (nguồn phụ) |
| OSV | Không | | Gói có mã `MAL-` (gói độc đã biết) không |
| PyPI | Không | | Gói còn trên PyPI hay đã bị gỡ |
| MalwareBazaar | Có, nhưng tạm bỏ | `MALWAREBAZAAR_API_KEY` | Tài khoản abuse.ch đang bị khoá khi đăng ký, để trống |

Thiếu key nào thì tool ghi `"skipped"` cho dịch vụ đó và chạy tiếp, không lỗi.

## Bước 0: tạo file `.env`

Ở thư mục gốc repo:

```powershell
Copy-Item .env.example .env
notepad .env
```

`.env` đã có trong `.gitignore`. **Không commit, không dán key vào nhóm chat hay issue.**
Mỗi thành viên nên dùng key riêng vì hạn mức VirusTotal tính theo key.

## 1. VirusTotal

1. Vào <https://www.virustotal.com/gui/join-us> và đăng ký tài khoản (gói Community, miễn phí).
2. Mở email, bấm link xác nhận tài khoản rồi đăng nhập.
3. Bấm avatar ở góc trên bên phải, chọn **API key**.
4. Bấm biểu tượng copy cạnh key (chuỗi 64 ký tự hex).
5. Dán vào `.env`: `VT_API_KEY=<key>`.

Giới hạn bản miễn phí: **4 request/phút**, 500 request/ngày, chỉ dùng phi thương mại.
Code đã tự giới hạn 4 request/phút và cache kết quả 7 ngày trong `.cache/hash_lookup/`.

## 2. AlienVault OTX

1. Vào <https://otx.alienvault.com> và bấm **Sign Up**, đăng ký bằng email.
2. Mở email, bấm link xác nhận rồi đăng nhập.
3. Bấm avatar ở góc trên bên phải, chọn **Settings**.
4. Mục **OTX Key** hiện key (chuỗi 64 ký tự hex). Copy nó.
5. Dán vào `.env`: `OTX_API_KEY=<key>`.

Nếu lộ key: cũng ở trang Settings, bấm nút tạo key mới để key cũ hết hiệu lực.

Lưu ý: pulse OTX do cộng đồng tạo nên nhãn họ rất nhiễu (ví dụ file test EICAR bị gắn cả Emotet, Mirai).
Agent chỉ dùng OTX làm nguồn phụ, không kết luận họ chỉ dựa vào OTX.

## 3. Kiểm tra key

Dùng hash và tên gói **công khai**, không cần mẫu độc:

```powershell
# EICAR: file test công khai, VirusTotal và OTX chắc chắn có
python -m tools.hash_lookup --sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f --no-cache

# Gói độc đã bị gỡ khỏi PyPI, có mã MAL-2024-4920 trên OSV
python -m tools.hash_lookup --name colorama-py --no-cache
```

Kết quả đúng:

- `virustotal.found: true`, `malicious` khoảng 60;
- `otx.found: true`, có `pulse_count`;
- `osv.malicious_ids` chứa `MAL-2024-4920`;
- `pypi.on_pypi: false`.

Nếu thấy `"error": "... từ chối API key ..."` thì key sai hoặc chưa xác nhận email.
Nếu thấy `"skipped": "chưa đặt ..."` thì `.env` chưa có key đó hoặc đang chạy lệnh ở thư mục khác thư mục gốc repo.
