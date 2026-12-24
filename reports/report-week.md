# Báo cáo tiến độ – Đồ án CMP198

**Đề tài:** Agent ReAct phân tích gói PyPI độc hại bằng GuardDog/Semgrep và tự sinh luật YARA
**Repo:** https://github.com/UngVangDaiLam/PTMD (nhánh `main`)
**Cập nhật:** 24/12/2026 (tuần 5). Bản này viết lại từ đầu, các bản cũ xem trong lịch sử git.

## 1. Tóm tắt

- Agent đã chạy thật trong VM Kali với `qwen2.5:7b`. Lượt 6e (13/12, luồng cũ): 3/3 mẫu độc kết luận đúng.
- Sau góp ý giữa kỳ, nhóm đã bỏ trình tự gọi tool cố định, bỏ Random Forest và cho agent dừng khi đủ bằng chứng (Hiệp, 23–24/12).
- 24/12 sửa thêm phần bằng chứng: tool đánh mã E1, E2…, mô hình chỉ kết luận và trích mã, code điền phần còn lại (mục 3).
- Luồng mới đã chạy thử **một mẫu** (suyo) với Ollama thật: verdict đúng, 288 giây (mục 4). Chưa đủ để kết luận, vẫn phải đo trước/sau trong VM (mục 6).
- Theo góp ý của thầy, tăng bộ chấm từ 50 lên **200 gói** (100 độc, 100 sạch) và từ 11 lên **67 họ**. Danh sách đã chọn xong, chưa chạy.

## 2. Góp ý của thầy và tình trạng

| Góp ý | Đã làm | Còn thiếu |
|---|---|---|
| Agent chạy tuần tự, không tự quyết định | Code quét nhanh rồi xếp gói low / medium / high; mô hình tự chọn tool trong số được mở | Nhật ký chạy thật của luồng mới |
| Tốn token, thời gian | Dừng khi đủ bằng chứng, tối đa 4 / 8 / 12 bước; prompt và báo cáo mô hình phải viết ngắn hơn | Số đo trước/sau |
| Có LLM rồi còn dùng Random Forest | Bỏ hẳn, còn 9 tool | |
| Mô hình bịa | Mã bằng chứng, IOC phải có trong output tool, luật YARA do code dựng | Tỉ lệ bịa đo trên bộ mẫu |
| Mẫu còn ít | Chọn thêm 75 gói độc (56 họ mới) và 75 gói sạch; `run_eval --data` chạy được bộ này, `metrics` chấm verdict khi chưa có đáp án chi tiết | Tải mẫu, chạy, làm đáp án chi tiết cho 15 mẫu |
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

### 3.3. Sửa sau lần chạy thử suyo

1. **Webhook Discord bị rơi khỏi luật YARA:** code bỏ IOC dài quá 120 ký tự, webhook này dài 121. Nâng ngưỡng lên 256.
2. **`hash` trong luật YARA bị rỗng:** luật được dựng trước khi ghi SHA-256 vào báo cáo.
3. **Gọi lặp:** mô hình gọi lại tool cũ 3 lần, tốn 77 giây và 52% số token. Giờ lần lặp đầu bị nhắc ngay, lần thứ hai thì chỉ còn một bước để kết luận. Lời nhắc không gợi ý verdict.
4. **Bằng chứng hiển thị sai dòng:** báo cáo hiện dòng đầu của đoạn mã đã đọc thay vì dòng có webhook. Nguồn của họ mã độc cũng bị trùng.

### 3.4. Đo phần tĩnh trên bộ mở rộng và sửa theo kết quả

Trên 75 mẫu độc: 51 dừng sớm, 2 bị xếp low, 2 không giải nén được. Trên 75 gói sạch: 9 dừng sớm (12%). Các rule tự viết `cmp198-*` chỉ trúng 1 gói sạch ở bước này; `cmp198-shell-download-exec` là rule duy nhất làm dừng sớm 7 mẫu độc.

Đã sửa: triage không còn bỏ qua file mã lớn; giới hạn tỉ lệ nén chỉ áp dụng với file từ 10 MB; bỏ 2 rule GuardDog khỏi danh sách dừng sớm (0 mẫu độc, 3 gói sạch); thay mẫu `raydium` vì zip rỗng.

| 75 độc + 75 sạch | Trước | Sau |
|---|---|---|
| Mẫu độc bị xếp low | 2 | 0 |
| Mẫu độc không giải nén được | 2 | 0 |
| Mẫu độc dừng sớm | 51 | 53 |
| Gói sạch dừng sớm | 9 (12%) | 6 (8%) |

Bản sửa làm theo chính bộ này nên số "sau" có thể đẹp hơn thực tế. Dừng sớm chưa phải verdict. Chi tiết: `data/BO-MAU.md` mục 6.

### 3.5. Thêm bước kiểm chứng trước khi kết luận

Đo phần tĩnh trên bộ cũ: dừng sớm 23/25 mẫu độc eval, 44/49 train, 9/9 reserve (không tính một gói rỗng) và 0/54 gói sạch. Trên bộ mới là 53/75 và 6/75. Rule được chỉnh khi đã nhìn bộ cũ nên bộ cũ cho số đẹp hơn; tăng mẫu mới thấy điều này.

Chạy thử 8 gói với Ollama (25/12): đúng nhãn 3/3 mẫu độc nhưng báo nhầm 4/5 gói sạch, trong đó 3 gói cố ý chọn ca khó. Mô hình thấy một rule là kết luận ngay, chưa xem mã. `ether-account` đúng nhãn nhưng sai lý do. Đã sửa:

1. **Kiểm chứng:** code đưa đoạn mã bị cảnh báo, cho biết khi nào nó chạy và gói tự mô tả là gì. Mô hình phải trả lời dữ liệu gì, đi đâu, có hợp chức năng không, rồi mới kết luận. Được gọi thêm một tool nếu cần. Áp dụng cả khi mô hình định nói sạch mà còn dấu hiệu mạnh.
2. **Siết `malicious`:** chỉ dựa vào khả năng chung (đọc file, gọi mạng, URL) thì hạ xuống `suspicious`. Câu trả lời mâu thuẫn với kết luận cũng hạ.
3. **Rule `cmp198-env-exfil`:** chỉ bắt khi biến môi trường là dữ liệu gửi đi, không bắt khi nó chỉ chọn địa chỉ hoặc làm header xác thực.
4. **`--no-osv` tắt luôn tra PyPI:** mẫu độc đã bị PyPI gỡ nên tra PyPI cũng là lộ đáp án. `run_eval` từ chối chạy nếu thiếu Semgrep hoặc GuardDog.

**Chưa chạy lại với Ollama.** Mỗi gói có thể thêm một lượt gọi mô hình, và một số mẫu độc có thể tụt xuống `suspicious`.

### 3.6. Đã kiểm tra

- `pytest` trên Windows: 397 qua, 23 bỏ qua; có thêm Semgrep 1.190.0 thì 403 qua, 17 bỏ qua (cần VM hoặc thư viện chưa cài). Riêng các test YARA đã chạy thêm với `yara-python` 4.5.4 thật.
- Độ dài prompt trên một gói giả trong test (đếm ký tự, không phải token):

| | Luồng triage trước khi sửa | Sau khi sửa |
|---|---|---|
| System prompt | 5.088 | 3.212 |
| Toàn bộ lượt đầu | 6.283 | 4.235 |
| Mẫu báo cáo mô hình phải điền | 737 | 233 |

- **Chưa kiểm tra:** chạy lại với Ollama sau khi sửa 4 lỗi ở mục 3.3.

## 4. Kết quả đã có

**Lượt 6e, luồng cũ, `qwen2.5:7b` chạy CPU (13/12):**

| Mẫu | Verdict | IOC đúng | ATT&CK đúng | YARA (TPR / FPR) | Thời gian | Token |
|---|---|---|---|---|---|---|
| suyo 1.1.1 | malicious ✅ | 1/1 | 1/3 | không có luật hợp lệ | 1.128 s | 50.894 |
| pyaacv 0.1 | malicious ✅ | 1/2 | 1/4 | 0,0 / 0,0 | 729 s | 36.880 |
| aiogram-types-v3 3.0.5 | malicious ✅ | 1/1 | 2/5 | 1,0 / 0,0 | 646 s | 32.807 |

Không lấy bảng này làm mốc "trước", vì từ đó tới nay rule và code đã đổi. Phải chạy lại luồng cũ.

**Chạy thử luồng mới trên suyo 1.1.1 (24/12, trước khi sửa 4 lỗi ở mục 3.3, có bật OSV nhưng mô hình không gọi):** malicious, 6 bước, 288 giây, 14.335 token, IOC 1/1, ATT&CK 2/3, YARA TPR 1,0 / FPR 0,0 trên bộ chấm nhưng chỉ 0,333 trên bộ chỉnh. Mô hình trích mã E có thật.

Mô tả "gửi dữ liệu thu thập từ môi trường máy" có vẻ **không đúng với mã**: ở `suyo/core.py` dòng 40–59, `os.environ` chỉ dùng để đổi địa chỉ webhook, nội dung gửi đi là một câu thử cố định. Đáp án của nhóm cũng ghi giống vậy (kèm T1552.001). Cần xem cả gói trong VM trước khi sửa đáp án.

**Triage trên 58 gói sạch mới (24/12, không dùng LLM):** 37 gói bị xếp high, 5 gói (8,6%) chạm quy tắc dừng sớm, đều do rule GuardDog. Đây chưa phải tỉ lệ báo nhầm của agent, vì verdict do mô hình quyết định.

## 5. Hạn chế cần nói trong báo cáo cuối

- Code kiểm được bằng chứng có thật, nhưng chưa kiểm được mô hình có diễn giải đúng đoạn mã đó không. Phần này phải chấm tay.
- Bảng rule → ATT&CK và một số rule Semgrep được chỉnh khi đã xem mẫu chấm, nên kết quả trên 25 mẫu đó đẹp hơn thực tế.
- Phần lớn mẫu DataDog do chính GuardDog phát hiện, bộ dữ liệu thiên về GuardDog.
- Bộ chấm cũ chỉ có 1 mẫu `reverse_shell` và 1 mẫu `other`. Bộ mở rộng thêm 9 và 6 mẫu, nhưng không có thêm `cryptominer` (3 mẫu, cùng một họ).
- Bộ mở rộng chỉ chấm verdict, trừ 15 mẫu có đáp án chi tiết. Loại hành vi của bộ này suy từ mô tả OSV, chưa xác minh bằng mã.
- Luồng tuần tự cũ vẫn để mô hình chỉnh YARA trên chính bộ eval, nên TPR/FPR của luồng cũ và luồng mới không so trực tiếp được.
- Họ `shai_hulud_worm` không có mẫu trong `data/train`, luật phải chỉnh trên mẫu cùng loại hành vi. Năm họ chỉ có 1 mẫu trong tập chấm nên không có `tpr_other`.

## 6. Việc tiếp theo

| Việc | Ai |
|---|---|
| Chạy lại 8 gói thử và 6 gói chưa từng xem, có bước kiểm chứng | Trần Bảo |
| Đo trước/sau trên 3 mẫu độc và 5 gói sạch, thêm lượt tắt OSV | Trần Bảo |
| Xem lại việc bỏ 2 rule GuardDog và 6 gói sạch còn dừng sớm | Hiệp |
| Ghép bảng so sánh, chấm tay hành vi | Đại Lâm |
| Xem lại đáp án suyo 1.1.1; duyệt 15 mẫu và làm đáp án chi tiết (xem mã trong VM) | Trí Hoàng |
| Soát 75 gói sạch mở rộng, kiểm chéo số 5/58 | Phan Bảo |
| Khóa code, chạy 150 gói mở rộng × 1 lần với `--no-osv` | Trần Bảo |
| Bộ 25 + 25 cũ × 3 lần, prompt injection, báo cáo, slide, video | Cả nhóm |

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
