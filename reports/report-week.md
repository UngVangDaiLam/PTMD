# Báo cáo tiến độ – Đồ án CMP198

**Đề tài:** Agent ReAct phân tích gói PyPI độc hại bằng GuardDog/Semgrep và tự sinh luật YARA
**Repo:** https://github.com/UngVangDaiLam/PTMD (nhánh `main`)
**Cập nhật:** 24/12/2026 (tuần 5). Bản này viết lại từ đầu, các bản cũ xem trong lịch sử git.

## 1. Tóm tắt

- Agent đã chạy thật trong VM Kali với `qwen2.5:7b`. Lượt 6e (13/12, luồng cũ): 3/3 mẫu độc kết luận đúng.
- Sau góp ý giữa kỳ, nhóm đã bỏ trình tự gọi tool cố định, bỏ Random Forest và cho agent dừng khi đủ bằng chứng (Hiệp, 23–24/12).
- 24/12 sửa thêm phần bằng chứng: tool đánh mã E1, E2…, mô hình chỉ kết luận và trích mã, code điền phần còn lại (mục 3).
- **Chưa có số đo của luồng mới.** Token, thời gian, tỉ lệ bịa trước/sau phải chạy trong VM (mục 6).

## 2. Góp ý của thầy và tình trạng

| Góp ý | Đã làm | Còn thiếu |
|---|---|---|
| Agent chạy tuần tự, không tự quyết định | Code quét nhanh rồi xếp gói low / medium / high; mô hình tự chọn tool trong số được mở | Nhật ký chạy thật của luồng mới |
| Tốn token, thời gian | Dừng khi đủ bằng chứng, tối đa 4 / 8 / 12 bước; prompt và báo cáo mô hình phải viết ngắn hơn | Số đo trước/sau |
| Có LLM rồi còn dùng Random Forest | Bỏ hẳn, còn 9 tool | |
| Mô hình bịa | Mã bằng chứng, IOC phải có trong output tool, luật YARA do code dựng | Tỉ lệ bịa đo trên bộ mẫu |
| Fine-tune SLM | Chưa làm: ít dữ liệu, VM chỉ có CPU. Để ở hướng phát triển | |
| Bối cảnh đề tài, sơ đồ khối, giải thích tool | `boi-canh-de-tai.md`, `docs/LUONG-AGENT.md`, `docs/TRA-LOI-GOP-Y.md` | |

## 3. Thay đổi ngày 24/12

### 3.1. Lỗi tìm thấy

1. Semgrep chưa đăng nhập trả `requires login` thay cho đoạn mã, nên mô hình chỉ thấy tên rule.
2. Code chỉ kiểm tên tool trong bằng chứng, nên một hành vi bịa vẫn lọt nếu ghi đúng tên tool (đã gặp ở mẫu pyaacv).
3. Lời nhắc dừng sớm ghi sẵn "verdict malicious", tức là code gợi ý luôn kết luận. Có 5/58 gói sạch mới chạm quy tắc này.
4. Mô hình phải chép lại file, dòng, IOC, ATT&CK. Phần này vừa tốn token vừa dễ sai.

### 3.2. Cách làm mới

```
read_metadata + triage (code) → mô hình chọn tool → tool trả bằng chứng E1, E2...
   → mô hình trả verdict + mô tả ngắn kèm mã E
   → code kiểm mã E, điền file/dòng/IOC/ATT&CK/họ → code dựng và thử luật YARA
```

| Mô hình quyết định | Code làm |
|---|---|
| Gọi tool nào, với tham số gì | Chạy triage, mở tool theo mức |
| Verdict, mức tin cậy, loại hành vi | Lấy đoạn mã thật theo file:dòng |
| Mô tả hành vi, chọn bằng chứng | Loại mã E không tồn tại và IOC không có trong output tool |
| | Điền IOC, ATT&CK, họ; dựng và thử YARA |

- **Verdict:** mô hình nói `malicious` mà không có bằng chứng nào thì hạ xuống `suspicious/low`. Mô hình nói `benign` trong khi có dấu hiệu mạnh thì giữ nguyên verdict nhưng ghi vào `unknowns` để người xem lại.
- **ATT&CK và YARA vẫn đủ:** sau khi kết luận độc, code tự chạy `semgrep_scan` và `fuzzy_similarity` nếu mô hình chưa gọi. Phần này không tốn token.
- **OSV không còn tự dừng agent:** trước đây có mã `MAL-` là agent kết luận ngay dù chưa xem mã. Giờ code chạy Semgrep luôn và đưa kết quả cho mô hình trước khi kết luận. Semgrep không thấy gì thì agent phải đọc mã tiếp. Báo cáo nào vẫn chỉ dựa vào tra cứu sẽ có `stats.lookup_only`.
- **Tắt OSV:** thêm cờ `--no-osv`. Cả 25 mẫu chấm đều có mã `MAL-` trên OSV, nếu để bật thì agent chỉ cần tra danh sách.
- **Luật YARA** (rút từ code Buổi 2 của thầy):
  - Trước đây chỉnh luật và chấm luật trên cùng một bộ nên TPR/FPR lạc quan. Giờ chỉnh trên `data/train`, chấm một lần trên bộ eval.
  - TPR tính trên mẫu **cùng họ** như yêu cầu. Trước đây lọc theo loại hành vi, nên luật của một họ stealer bị chấm trên mọi mẫu stealer.
  - Mỗi URL, tên miền, IP có thêm chuỗi `base64` để bắt biến thể giấu URL.
  - Ghi thêm `tpr_other` (không tính chính gói đang phân tích) và kết quả của luật chỉ có IOC để so sánh. Bảng này nằm trong output của `eval.metrics`.
  - Luật có đủ `description`, `author`, `date`, `hash`.
- Luồng tuần tự cũ (`--triage off`) giữ nguyên để so sánh. Riêng sửa lỗi Semgrep áp dụng cho cả hai luồng.

### 3.3. Đã kiểm tra

- `pytest` trên Windows: 375 qua, 22 bỏ qua (cần VM hoặc thư viện chưa cài). Riêng các test YARA đã chạy thêm với `yara-python` 4.5.4 thật.
- Độ dài prompt trên một gói giả trong test (đếm ký tự, không phải token):

| | Luồng triage trước khi sửa | Sau khi sửa |
|---|---|---|
| System prompt | 5.088 | 3.212 |
| Toàn bộ lượt đầu | 6.283 | 4.235 |
| Mẫu báo cáo mô hình phải điền | 737 | 233 |

- **Chưa kiểm tra:** chạy với Ollama thật, chạy trên mẫu độc, tốc độ thật.

## 4. Kết quả đã có

**Lượt 6e, luồng cũ, `qwen2.5:7b` chạy CPU (13/12):**

| Mẫu | Verdict | IOC đúng | ATT&CK đúng | YARA (TPR / FPR) | Thời gian | Token |
|---|---|---|---|---|---|---|
| suyo 1.1.1 | malicious ✅ | 1/1 | 1/3 | không có luật hợp lệ | 1.128 s | 50.894 |
| pyaacv 0.1 | malicious ✅ | 1/2 | 1/4 | 0,0 / 0,0 | 729 s | 36.880 |
| aiogram-types-v3 3.0.5 | malicious ✅ | 1/1 | 2/5 | 1,0 / 0,0 | 646 s | 32.807 |

Không lấy bảng này làm mốc "trước", vì từ đó tới nay rule và code đã đổi. Phải chạy lại luồng cũ.

**Triage trên 58 gói sạch mới (24/12, không dùng LLM):** 37 gói bị xếp high, 5 gói (8,6%) chạm quy tắc dừng sớm, đều do rule GuardDog. Đây chưa phải tỉ lệ báo nhầm của agent, vì verdict do mô hình quyết định.

## 5. Hạn chế cần nói trong báo cáo cuối

- Code kiểm được bằng chứng có thật, nhưng chưa kiểm được mô hình có diễn giải đúng đoạn mã đó không. Phần này phải chấm tay.
- Bảng rule → ATT&CK và một số rule Semgrep được chỉnh khi đã xem mẫu chấm, nên kết quả trên 25 mẫu đó đẹp hơn thực tế.
- Phần lớn mẫu DataDog do chính GuardDog phát hiện, bộ dữ liệu thiên về GuardDog.
- Tập chấm chỉ có 1 mẫu `reverse_shell` và 1 mẫu `other`, không kết luận riêng được cho hai loại này.

- Luồng tuần tự cũ vẫn để mô hình chỉnh YARA trên chính bộ eval, nên TPR/FPR của luồng cũ và luồng mới không so trực tiếp được.
- Họ `shai_hulud_worm` không có mẫu trong `data/train`, luật phải chỉnh trên mẫu cùng loại hành vi. Năm họ chỉ có 1 mẫu trong tập chấm nên không có `tpr_other`.

## 6. Việc tiếp theo

| Việc | Ai |
|---|---|
| Pull, chạy `pytest` và `triage_stats` trong VM | Trần Bảo |
| Đo trước/sau trên 3 mẫu độc và 5 gói sạch, thêm lượt tắt OSV | Trần Bảo |
| Chạy triage trên 72 mẫu độc mới. Chưa sửa rule trước khi có số này | Trần Bảo |
| Sửa 5 ca dừng sớm nhầm sau khi có số trên | Hiệp |
| Ghép bảng so sánh, chấm tay hành vi | Đại Lâm |
| Soát đáp án 25 mẫu độc | Trí Hoàng |
| Kiểm chéo số 5/58 gói sạch | Phan Bảo |
| Bộ đầy đủ × 3 lần, báo cáo, slide, video | Cả nhóm |

Lệnh đo trong VM (mở `tmux` trước, rồi kích hoạt `.venv`):

```bash
S="2025-09-19-suyo-v1.1.1 2024-10-14-pyaacv-v0.1 2025-12-28-aiogram-types-v3-v3.0.5"
python -m eval.run_eval --runs 1 --sets malicious --samples ${=S} --triage off --tag truoc
python -m eval.run_eval --runs 1 --sets malicious --samples ${=S} --triage on --tag sau
python -m eval.run_eval --runs 1 --sets malicious --samples ${=S} --triage on --no-osv --tag sau-khong-osv
python -m eval.run_eval --runs 1 --sets benign --limit 5 --triage off --tag truoc-sach
python -m eval.run_eval --runs 1 --sets benign --limit 5 --triage on --tag sau-sach
```

Các bước ghép bảng: `docs/DO-TRUOC-SAU.md`. Phần code và tài liệu có AI (Claude) hỗ trợ.
