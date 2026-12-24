# Bàn giao đồ án PTMD (CMP198): đã làm gì, ai làm gì tiếp

Ngày 23/12/2026. Người gửi: Hồ Đắc Hiệp. Phần code và tài liệu dưới đây có AI (Claude) hỗ trợ, báo cáo cuối phải ghi rõ.

## Tóm tắt

- Thầy chê agent chạy tuần tự hết 10 tool, tốn token và thời gian. **Đã sửa code**: agent xếp mức nghi ngờ trước, chỉ mở tool cần thiết, đủ bằng chứng thì dừng.
- **Dữ liệu ít** là điểm yếu thật, cách xử lý ở mục 3.
- **Chưa có số chứng minh** là nhanh hơn hay tốt hơn. Phải chạy trong VM của Trần Bảo mới có.
- Code mới đang nằm trên máy Hiệp, **chưa lên GitHub**. Mọi người chờ Hiệp báo đã push rồi mới `git pull`.

## 1. Đã làm

| Góp ý của thầy | Đã xử lý | Xem ở đâu |
|---|---|---|
| Agent chạy tuần tự, không tự quyết định | Đọc metadata và quét nhanh bằng code (triage), xếp gói vào low / medium / high. Mỗi mức mở số tool khác nhau, SLM chọn tool trong số đó | `agent/triage.py` |
| Tốn token, thời gian | Dừng sớm khi đủ bằng chứng. Giới hạn 4 / 8 / 12 bước theo mức | `agent/react_loop.py` |
| Có LLM rồi còn dùng Random Forest | Bỏ hẳn RF, không dùng cả khi đánh giá. Agent còn 9 tool | `tools/registry.py` |
| SLM hay bịa | Luật YARA do code dựng sau báo cáo, SLM không viết. Nhận định không trỏ được về tool đã chạy thì bị loại (cơ chế này có từ trước) | `agent/yara_post.py` |
| Sơ đồ khối, liên kết giữa các tool, JSON từ đâu ra | Có sơ đồ và giải thích | `docs/LUONG-AGENT.md`, `docs/luong-agent.png` |
| Gói PyPI là gì, khác `.exe`, payload kích hoạt khi nào, DIE, vai trò GuardDog/Semgrep | Đã viết câu trả lời | `docs/TRA-LOI-GOP-Y.md` |
| Fine-tune Qwen2.5-7B | **Chưa làm**, để hướng phát triển: quá ít dữ liệu, VM chỉ có CPU | `docs/TRA-LOI-GOP-Y.md` mục 7 |

**Đã kiểm tra:** `pytest` 376 pass (sau khi bỏ RF). Trên 54 gói sạch, không gói nào bị dừng sớm nhầm. Con số này lạc quan vì danh sách rule được chọn sau khi đã xem chính 54 gói đó.

**Chưa kiểm tra:** triage trên mẫu độc, chạy thật với Ollama, token/thời gian trước và sau, tỉ lệ bịa.

## 2. Việc tiếp theo

Thứ tự: Hiệp push → Trần Bảo chạy bước 1 và 2 → Lâm dựng bảng → Trần Bảo chạy bộ đầy đủ → Lâm viết báo cáo. Trí Hoàng và Phan Bảo làm song song.

Phần của Trần Bảo và Lâm bám bảng phân công v4, có thêm bước đo triage. Việc train `ml_classify` trong v4 bỏ luôn, báo cáo cuối không đưa số RF vào. Các việc ghi **[đề xuất]** là mới, cả nhóm thống nhất rồi hãy làm.

### Hồ Đắc Hiệp

1. Push code lên `main` rồi báo nhóm. **Cả nhóm đang chờ việc này.** Không add `.env` và `.env.example`.
2. Sửa triage nếu Trần Bảo báo có mẫu độc bị xếp mức low. [đề xuất]
3. Gửi Lâm đoạn mô tả phần mình đã làm.

### Trần Bảo (người duy nhất chạy mẫu độc, trong VM)

1. `git pull`, chạy `pytest`. Đặt `CMP198_SANDBOX=1` và `sample_zip_password: infected` trong `config.yaml` của VM (không commit dòng này).
2. Kiểm triage, không cần LLM:
   ```
   python -m scripts.triage_stats --password infected --out reports/triage-stats.md
   ```
   Chạy thêm trên các mẫu đã có sẵn trong VM: [đề xuất]
   ```
   python -m scripts.triage_stats --password infected --data data/train --out reports/triage-stats-train.md
   python -m scripts.triage_stats --password infected --data data/reserve --sets malicious --out reports/triage-stats-reserve.md
   ```
   - Có mẫu độc nào ở mức **low** thì dừng, gửi kết quả cho Hiệp.
   - Có gói sạch nào bị dừng sớm thì cũng dừng và báo.
3. Đo trước/sau trên 3 mẫu đã báo cáo và 5 gói sạch, lệnh có sẵn trong `docs/DO-TRUOC-SAU.md` bước 2 và 3. Phải chạy lại cả luồng cũ (`--triage off`), không lấy số cũ trong slide.
4. Gửi Lâm các thư mục `eval/results/...`. **Không gửi mẫu độc.**
5. Khi bảng số ổn, chạy bộ đầy đủ × 3 lần theo `eval/experiment_plan.md`: 7B trước, 3B sau, kèm bộ prompt injection có và không có `--no-guard`. Chạy thêm `python -m eval.run_baseline` để có số "chỉ GuardDog". Lệnh injection có sẵn trong `data/BO-MAU.md` mục 4.
6. Khi Hoàng có danh sách, tải khoảng 70 mẫu độc mới vào `data/mo-rong/malicious` (thư mục riêng, **thêm vào `.gitignore` trước khi chép**), rồi chạy `triage_stats` như bước 2 với `--data data/mo-rong --sets malicious`. [đề xuất]
7. Chỉnh YARA để đạt TPR ≥ 90%, FPR = 0. Cuối cùng gắn tag bản nộp trên `main`.

> **Thời gian chạy:** lượt cũ mất khoảng 14 phút mỗi mẫu. Với tốc độ đó, 50 mẫu × 3 lần là khoảng 35 giờ cho một model, chưa tính bộ injection. Luồng mới có thể nhanh hơn nhưng chưa đo. Nên chạy trong `tmux`; bị ngắt thì dùng `--resume`. Có số ở bước 3 rồi nhóm chốt có cần giảm số lần chạy của 3B không.

### Đại Lâm

1. Ghép bảng trước/sau khi có kết quả bước 3 của Trần Bảo:
   ```
   python -m eval.metrics <thư mục kết quả>
   python -m eval.compare <thư mục trước> <thư mục sau> --out reports/so-sanh-triage.md
   ```
2. Chấm tay `score/claims_review.csv` theo Đúng / Sai / Bịa / Bỏ sót, rồi chạy lại `eval.metrics`.
3. Báo cả token lẫn chất lượng (verdict, recall). Dừng sớm có thể làm giảm recall, nếu giảm thì phải ghi.
4. Đếm số mẫu dừng nhờ OSV (`stats.early_decision` trong báo cáo JSON). Mẫu eval nào cũng có mã `MAL-` trên OSV, nên những ca đó là tra danh sách, không phải agent tự phân tích.
5. Viết báo cáo cuối, slide, video demo. Phần khung và lý thuyết làm được ngay, lấy từ `docs/TRA-LOI-GOP-Y.md` và `docs/LUONG-AGENT.md`.

### Trí Hoàng

1. Sửa rule Semgrep nếu Trần Bảo báo lọt hoặc báo nhầm. Mỗi rule có test bằng snippet vô hại.
2. Đọc lại 25 file `data/ground_truth/` của mẫu độc, chỉ dựa vào bài phân tích công khai. Bổ sung hành vi và ATT&CK còn thiếu, chốt xong **trước khi** Lâm chấm. [đề xuất]
3. Chọn khoảng 70 mẫu độc mới từ danh sách DataDog theo tên + phiên bản, chỉ dựa vào mô tả OSV, không mở mẫu. Không trùng 84 mẫu trong `data/malicious_list.csv`. Xem mục 3. [đề xuất]

### Phan Bảo

1. Tải khoảng 50 gói sạch **mới** kiểu "giống độc", chưa có trong bộ hiện tại, rồi chạy triage để kiểm lại con số 0 báo nhầm ở trên. Làm được trên máy mình, không cần VM: [đề xuất]
   ```
   python -m scripts.fetch_sdist --from-file <danh sách mới> --out data/kiem-tra/benign
   python -m scripts.triage_stats --sets benign --data data/kiem-tra --out reports/triage-goi-sach-moi.md
   ```
   Máy phải cài được GuardDog và Semgrep. Có gói nào bị dừng sớm thì gửi Hiệp.
2. Trước khi nộp, kiểm repo không có mẫu độc, file nén hay `.env`.

### Cả nhóm

- Mỗi người gửi Lâm một đoạn mô tả phần mình làm.
- Đọc `docs/TRA-LOI-GOP-Y.md`, ai cũng phải tự giải thích được sơ đồ khối khi vấn đáp: chỗ nào SLM quyết định, chỗ nào code quyết định.

## 3. Vấn đề dữ liệu ít

**Đang có:** 84 mẫu độc (25 để chấm, 49 train, 10 dự phòng), 54 gói sạch (25 để chấm, 29 train), 10 cặp prompt injection.

**Đủ hay thiếu tuỳ việc:**

| Việc | Đủ chưa | Lý do |
|---|---|---|
| Chấm agent (có LLM) | Đủ theo quy mô nhóm đặt ra (20–30 độc, 20–30 sạch), nhưng kết luận yếu | Đúng cả 25/25 mẫu thì khoảng tin cậy 95% vẫn chỉ cho phép nói "từ khoảng 89% trở lên". Mỗi mẫu sai làm lệch 4% |
| Kết luận theo loại hành vi | **Thiếu** | Tập chấm chỉ có 1 reverse_shell và 1 other. 25 mẫu thuộc 11 họ, nên nhiều mẫu gần giống nhau |
| Kiểm triage và báo nhầm | **Thiếu, bổ sung được ngay** | Không cần LLM, chạy nhanh |
| Fine-tune Qwen | **Thiếu nhiều** | Cần nhật ký ReAct đúng, không chỉ cần thêm gói. Không lấy mẫu chấm ra train |

**Lý do quan trọng nhất để lấy mẫu mới:** ngày 13/12 nhóm đã viết thêm 4 rule Semgrep để lấp 11 mẫu độc bị lọt, và danh sách rule GuardDog của triage cũng chọn sau khi xem 54 gói sạch. Đo lại trên chính các gói đó thì kết quả đẹp hơn thực tế. Phải có mẫu chưa ai nhìn khi viết rule mới biết số thật.

**Cách xử lý [đề xuất]:** tăng dữ liệu ở phần chạy rẻ, giữ nguyên phần chạy đắt.

1. **Dùng ngay mẫu đã có.** Chạy triage trên cả 49 mẫu train và 10 mẫu dự phòng: từ 25 lên 84 mẫu độc mà không phải tải thêm.
2. **Lấy thêm khoảng 70 mẫu độc mới** từ DataDog (bộ này có 2.273 mẫu PyPI), ưu tiên reverse_shell, other và họ chưa có. Chỉ cần nhãn "độc" và loại hành vi, không cần đáp án chi tiết. Dùng để kiểm triage, Semgrep, GuardDog.
3. **Lấy thêm khoảng 50 gói sạch** kiểu "giống độc" để đo lại báo nhầm.
   Mẫu mới ở bước 2 và 3 phải **đo xong, ghi số lại trước**, rồi mới được sửa rule theo kết quả.
4. **Chấm agent vẫn dùng 25 + 25.** Thêm mẫu ở đây tốn khoảng 14 phút mỗi mẫu mỗi lượt (tốc độ luồng cũ) và phải viết đáp án tay. Nếu còn thời gian thì chỉ thêm 3–5 mẫu reverse_shell.

**Trong báo cáo phải ghi:** số mẫu luôn đi kèm tỉ lệ (vd. 24/25, không chỉ 96%), không kết luận riêng cho loại chỉ có 1 mẫu, và phần lớn mẫu DataDog do chính GuardDog phát hiện nên bộ dữ liệu thiên về GuardDog.

**Nếu thầy hỏi "data ít vậy sao tin được":** model không được train trên bộ này, nhưng rule thì có chỉnh theo một phần mẫu. Vì vậy nhóm đo lại phần tĩnh trên mẫu mới, và luôn công bố số mẫu kèm khoảng tin cậy.

## 4. Nhắc lại quy tắc

- Mẫu độc chỉ nằm trong VM. Không gửi mẫu lên nhóm chat, GitHub hay LLM đám mây.
- VirusTotal chỉ tra bằng SHA-256, không upload file.
- Giữ lại toàn bộ `logs/*.jsonl` của các lần chạy, thầy yêu cầu nộp nhật ký.
