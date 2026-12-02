# Phân công đồ án CMP198 (bản 3): Agent ReAct phân tích gói PyPI độc hại

Repo: https://github.com/UngVangDaiLam/PTMD

## Nguyên tắc

- VM chỉ chạy trên máy **Trần Bảo**, nên mọi việc đụng tới mẫu độc đều do Trần Bảo làm.
- Những người còn lại làm trên máy mình, dùng mock, dữ liệu giả, gói sạch hoặc gói giả độc tự viết (code vô hại).
- Hoàng viết đáp án, Trần Bảo chạy agent, Lâm chấm điểm. Không ai tự chấm phần của mình.
- Làm thẳng trên `main`, không cần mở PR hay chờ review: `git pull` trước khi làm, chạy `pytest` cho pass rồi commit và `git push origin main`. Nếu push bị từ chối vì người khác vừa push thì `git pull` (giải quyết xung đột nếu có) rồi push lại.
- Trước khi commit, sửa `git config user.name` cho đúng tên mình.

---

## Giai đoạn 1: Làm ngay, song song, không chờ ai

### Trần Bảo
1. Cài VM (Ollama, venv, pytest), chụp snapshot `PTMD-clean`.
2. Test zip có mật khẩu và TLSH trong VM.

### Trí Hoàng (việc này cả nhóm cần trước, vì Trần Bảo phải có danh sách mới tải mẫu được)
1. Chọn 20-30 mẫu PyPI trong bộ DataDog theo **tên + version**, trải đều các loại hành vi (stealer, downloader, reverse shell, beacon...). Gửi danh sách cho Trần Bảo.
2. Lập bảng theo dõi mẫu gồm các cột: tên, version, loại, SHA-256, đã có đáp án chưa.

### Đắc Hiệp
1. Thêm đo RAM vào `stats`. **Xong.**
2. Đặt VT key, rồi kiểm tra `hash_lookup` với VT, OTX, OSV và PyPI bằng hash công khai (MalwareBazaar bỏ vì tài khoản abuse.ch bị khoá). **Xong.**
3. Viết `eval/run_eval.py` (chạy bộ mẫu × N lần), test bằng agent mock. **Xong.**

### Đại Lâm
1. Viết `eval/metrics.py` tính Precision, Recall, F1, tỉ lệ bịa, tỉ lệ có dẫn chứng, độ ổn định, TPR/FPR và tỉ lệ bị injection. Phần này làm được bằng dữ liệu giả.
2. Viết `agent/report.py` để xuất báo cáo Markdown.

### Phan Bảo
1. Chọn và tải 20-30 gói sạch "giống độc" (gói nhỏ, `setup.py` tuỳ biến, có gọi HTTP, đọc biến môi trường) về máy mình. Ghi lý do chọn từng gói.
   ```
   pip download --no-deps --no-binary :all: <tên>
   ```
2. Cài Ollama trên máy mình.

---

## Giai đoạn 2: Sau khi có danh sách mẫu và gói sạch

### Trần Bảo
3. Tải mẫu DataDog vào VM theo danh sách của Hoàng, rồi điền SHA-256 vào bảng theo dõi.
4. Dựng chỉ mục fuzzy bằng `python -m tools.fuzzy build`.
5. Chạy GuardDog/Semgrep trên mẫu thật, ghi lại các mẫu bị lọt rồi gửi cho Hiệp.

### Trí Hoàng
3. Viết `ground_truth/*.json` cho mẫu độc (verdict, họ, IOC, hành vi, ATT&CK) dựa trên bài phân tích công khai, không mở code độc.
4. Làm bộ thử prompt injection: ít nhất 10 gói giả độc tự viết, có câu đánh lừa chèn vào comment, docstring và mô tả gói.
5. Hoàn thiện script train ML, test trên đặc trưng giả.

### Đắc Hiệp
4. Viết thêm rule Semgrep cho các mẫu bị lọt, dựa trên ghi chú của Trần Bảo và bài phân tích công khai. Mỗi rule có test bằng snippet tự viết.
5. Viết unit test cho các tool còn thiếu test.

### Phan Bảo
3. Viết ground truth cho gói sạch (verdict benign, không có IOC), rồi giao các gói sạch cho Trần Bảo đưa vào VM.
4. Chạy agent trên gói sạch, chỉnh prompt cho tới khi JSON ra ổn định, ghi lại các false positive. Push prompt lên `main`.
5. Code bản so sánh tool calling gốc của Ollama với cách tự parse JSON, chạy thử trên gói sạch.
6. Chạy thử qwen2.5:3b và 7b trên gói sạch để ước lượng thời gian và RAM.

### Đại Lâm
3. Chuẩn bị khung cho 2 thí nghiệm: "chỉ GuardDog" so với "agent điều phối nhiều tool", và "có" so với "không có lớp `<data>`".
4. Lập mẫu bảng "agent nói / thực tế / đúng-sai", xếp loại Đúng / Sai / Bịa / Bỏ sót.

---

## Giai đoạn 3: Chạy thật

Giai đoạn này chỉ bắt đầu khi đủ 3 điều kiện: prompt của Phan Bảo đã lên `main`, đã đủ ground truth, đã đủ bộ injection.

### Trần Bảo
6. Chạy features và train `ml_classify` (tách train/test hoặc cross-validation) trên mẫu thật, ghi điểm gửi Lâm.
7. Tinh chỉnh `yara_generate_test` cho đạt TPR ≥ 90%, FPR = 0.
8. Chạy toàn bộ thí nghiệm: bộ mẫu × 3 lần, với qwen2.5:3b và 7b, theo các cấu hình Lâm đưa ra, kèm bộ prompt injection. Xuất log/JSON gửi Lâm.

### Đại Lâm
5. Chấm điểm bằng `metrics.py` và điền bảng "agent nói / thực tế".

### Hiệp, Hoàng, Phan Bảo
- Sửa lỗi phát sinh trong phần của mình khi Trần Bảo báo.

---

## Giai đoạn 4: Hoàn thiện và nộp

- **Cả nhóm:** mỗi người gửi Lâm một đoạn mô tả phần mình đã làm.
- **Đại Lâm:** viết báo cáo cuối (có phần "AI hỗ trợ, mô hình gì, prompt gì"), báo cáo tuần, slide và video demo.
- **Phan Bảo:** trước khi nộp, kiểm tra repo không còn mẫu độc hay file `.env`.
- **Trần Bảo:** gắn tag cho bản nộp trên `main`.
