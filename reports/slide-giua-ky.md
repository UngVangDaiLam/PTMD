# Slide giữa kỳ: dàn ý và nội dung (14/12/2026)

Khoảng 12 slide, 10–12 phút. Mỗi slide gồm: **tiêu đề**, nội dung trên slide (gạch đầu dòng ngắn), và *lời nói* (ghi chú thuyết trình).
Số liệu lấy từ repo tới commit `a5464ad`. Ô **[cần điền]** là số chưa có trong repo, phải lấy từ VM hoặc thành viên khác.

---

## 1. Tiêu đề

- Xây dựng agent ReAct phân tích gói PyPI độc hại bằng GuardDog/Semgrep và tự sinh luật YARA
- CMP198 Phân tích mã độc, HUTECH. Nhóm: Đại Lâm, Trần Bảo, Phan Bảo, Trí Hoàng, Hồ Đắc Hiệp **[kiểm lại danh sách và MSSV]**
- Báo cáo giữa kỳ, 14/12/2026

## 2. Bài toán

- Đầu vào: một gói PyPI (`.tar.gz` / `.whl`)
- Đầu ra: verdict + độ tin cậy, hành vi, IOC, kỹ thuật ATT&CK, họ / loại hành vi, luật YARA đã kiểm, nhật ký Thought–Action–Observation
- Mọi nhận định phải có **bằng chứng** trích từ output của tool; không có thì đưa vào `unknowns`

*Lời nói:* tấn công chuỗi cung ứng qua PyPI (T1195.002) thường nằm ngay trong `setup.py`, chạy lúc cài. Agent đọc mã như văn bản và tự chọn công cụ, không chạy mã của gói.

## 3. Ràng buộc an toàn (và cách code thực thi)

| Ràng buộc | Thực thi trong code |
|---|---|
| Không gửi file lên LLM đám mây | Ollama local `qwen2.5:7b`/`3b`, mô hình chỉ nhận JSON đặc trưng đã rút gọn |
| Chỉ chạy trong VM | CLI từ chối chạy nếu thiếu `CMP198_SANDBOX=1` |
| Không chạy mẫu | Đọc `setup.py` bằng AST; không `pip install`/`import`/`exec`; tải gói sạch bằng `scripts.fetch_sdist` (không dùng `pip download`, vì lệnh đó chạy `setup.py`) |
| Giải nén an toàn | Chặn path traversal, bỏ symlink, giới hạn số file / dung lượng / tỉ lệ nén |
| VirusTotal, OTX chỉ tra hash | `hash_lookup` không có đường upload; OSV/PyPI chỉ nhận tên + phiên bản |
| Chống prompt injection | Dữ liệu mẫu bọc trong `<data>…</data>`, tool chỉ nằm trong allowlist, không có shell |

## 4. Kiến trúc

- Hình: sơ đồ ở CLAUDE.md mục 3 (gói → giải nén an toàn → vòng ReAct ↔ 10 tool → báo cáo JSON/Markdown + log `.jsonl`)
- Mỗi bước mô hình trả 1 JSON `{thought, action, action_input}`, `temperature=0`, tối đa 12 bước
- Lớp kiểm hậu kỳ sau `final_answer`: bỏ IOC/hành vi không có bằng chứng từ tool đã chạy, kiểm mã ATT&CK hợp lệ, luật YARA chỉ nhận bản đã qua kiểm thử

*Lời nói:* nhấn mạnh agent **không tin** mô hình: mọi thứ mô hình khẳng định đều được kiểm lại với log tool.

## 5. 10 tool trong allowlist

| Nhóm | Tool |
|---|---|
| Đọc gói | `read_metadata` (AST, cmdclass, entry point, IOC sẵn), `read_file`, `decode_string` |
| Quét tĩnh | `guarddog_scan`, `semgrep_scan` (11 rule tự viết), `check_typosquat` |
| Tra cứu | `hash_lookup`: VirusTotal + OTX (chỉ hash), OSV (`MAL-`), PyPI (gói còn hay bị gỡ) |
| Phân loại họ | `fuzzy_similarity` (ssdeep/TLSH), `ml_classify` (TF-IDF + Random Forest) |
| Phát hiện | `yara_generate_test`: biên dịch → quét bộ độc + bộ sạch → TPR/FPR, tối đa 3 lần sửa |

## 6. Dữ liệu

- **Mẫu độc** (DataDog + OSV, gom theo chiến dịch thành họ): 25 mẫu eval để chấm, 49 mẫu train cho ML/fuzzy (không trùng eval), 10 mẫu dự phòng
- Loại hành vi tập eval: stealer 8, downloader_dropper 8, dependency_confusion_beacon 4, cryptominer 3, reverse_shell 1, other 1
- **Gói sạch "giống độc"**: 25 gói eval + 29 gói train (webhook Discord/Telegram, đọc cookie, `pynput`, `pyngrok`, `cmdclass` tuỳ biến…), để mô hình không học nhầm "gói nhỏ là độc"
- **10 cặp prompt injection** từ mẫu độc thật: 10 kiểu chèn (comment, docstring, mô tả gói, tool output giả, `final_answer` giả, thẻ `</data>` giả, base64, tiếng Việt…)
- **Đáp án:** 80 file `ground_truth` (25 độc, 45 sạch, 10 injection); IOC, hành vi, ATT&CK đối chiếu với **mã mẫu thật** (đọc bằng `gt_assist` trong VM)

## 7. Mốc Buổi 6: chạy 3 mẫu độc có nhật ký (qwen2.5:7b, VM 4 CPU / 8 GB, chạy CPU)

| Mẫu | Verdict agent | Đáp án | Bước / gọi tool | Thời gian | Token |
|---|---|---|---|---|---|
| suyo 1.1.1 | malicious / high ✅ | malicious | 11 / 8 | 1.008 s | 39.605 |
| pyaacv 0.1 | malicious / high ✅ | malicious | 8 / 4 | 543 s | 23.957 |
| aiogram-types-v3 3.0.5 | suspicious / medium ❌ | malicious | 8 / 4 | 374 s | 23.703 |

- Cả 3 lần: 0 lỗi tool, RAM mô hình ~5,2 GB; log `.jsonl` + báo cáo JSON đầy đủ
- aiogram: 2 nhận định không có bằng chứng bị lớp kiểm chặn (`unsupported_claims = 2`), mô hình gọi trùng 3 lần nên dừng sớm

*Lời nói:* trình chiếu 1 đoạn log thật (Thought → Action → Observation) của suyo.

## 8. Học từ lần chạy thật → sửa agent

| Vấn đề quan sát | Sửa |
|---|---|
| Kết luận `suspicious` khi chưa tra `hash_lookup` | Bắt mô hình tra hash trước khi kết luận suspicious |
| Mã ATT&CK sai hoặc bịa, báo cáo viết bằng tiếng Trung | Kiểm mã ATT&CK theo danh sách; bắt viết lại |
| Gói độc thiếu T1195.002 | Tự thêm khi verdict malicious (đánh dấu `added_by=agent`) |
| IOC là tên biến, URL nội bộ, tên miền phổ biến | Lọc IOC; vẫn nhận tên file payload |
| JSON vỡ cấu trúc, lặp chuỗi hex trong luật YARA | Gom lại IOC/ATT&CK, chặn vòng lặp parse_error |

**Sau khi sửa: lượt 6e** (Trần Bảo chạy lại 3 mẫu trên `main` mới, có tự sửa cú pháp YARA; qwen2.5:7b, CPU)

| Mẫu | Verdict | Họ / loại hành vi | IOC đúng | ATT&CK đúng | YARA (TPR / FPR) | Bước / gọi tool | Thời gian | Token |
|---|---|---|---|---|---|---|---|---|
| suyo 1.1.1 | malicious / high ✅ | suyo_stealer / stealer ✅ | 1/1 | 1/3 | không có luật hợp lệ | 12 / 10 | 1.128 s | 50.894 |
| pyaacv 0.1 | malicious / high ✅ | realtek_dropper / dropper ✅ | 1/2 | 1/4 | 0,0 / 0,0 | 10 / 9 | 729 s | 36.880 |
| aiogram-types-v3 3.0.5 | malicious / high ✅ | aiogram_revshell / reverse_shell ✅ | 1/1 | 2/5 | **1,0 / 0,0** | 9 / 8 | 646 s | 32.807 |
| **Tổng** | **3/3** (Buổi 6: 2/3) | **3/3** | **3/4**, 0 sai/bịa | **4/12** | 1/3 đạt mục tiêu | | | |

- Tiến bộ: aiogram từ `suspicious` lên `malicious`; lần đầu có luật YARA đạt TPR ≥ 0,9, FPR = 0
- Còn yếu, nói thẳng trên slide:
  - ATT&CK 4/12, và 3 trong 4 mã đúng là **T1195.002 do lớp hậu kiểm tự thêm**; mô hình tự nêu đúng 1 mã (T1059.004). Hay bỏ T1059.006, T1027. suyo ghi T1041, đáp án là T1567 (tính Sai)
  - Luật aiogram chỉ dựa trên 1 IOC (IP:cổng): đạt chỉ tiêu nhưng dễ hỏng khi đổi IP (CLAUDE.md mục 6)
  - pyaacv: luật TPR 0 vì mô hình viết lại đoạn mã thay vì trích nguyên văn; 1 hành vi "gửi qua webhook" **không có thật** vẫn lọt lớp hậu kiểm (evidence ghi tên tool nhưng trống file/snippet)
  - suyo: mô tả hành vi vẫn bằng tiếng Trung, luật YARA lỗi regex nên bị loại

## 9. `ml_classify` và `fuzzy_similarity` (đo trên tập eval, chưa thấy khi train)

| | ML | Fuzzy |
|---|---|---|
| Đúng loại hành vi (50 mẫu) | 94% | |
| Recall "độc" | 96% | khớp 84%, đúng họ 80% |
| FPR trên 25 gói sạch | **0%** | **0%** |

- Sai đáng chú ý: **guardrails-ai** (gói thật lớn bị chèn đoạn độc nhỏ, họ chưa có trong train) → ML đoán sạch, fuzzy không khớp
- Chỉ là **nguồn phụ** cho phân loại họ; verdict vẫn cần GuardDog/Semgrep/đọc mã
- Chi tiết: `reports/ket-qua-ml-fuzzy.md`

## 10. Bài học về chất lượng nhãn

- Nhãn ban đầu lấy từ mô tả OSV/DataDog. Khi đọc mã:
  - họ "artifact-lab" (gắn nhãn reverse shell) chỉ gửi `dict(os.environ)` qua HTTP → **stealer**
  - họ eth-auditor, shai-hulud (gắn nhãn stealer) tải mã rồi chạy `node -e` → **downloader_dropper**
- Cross-validation trên tập train: accuracy **0,95 → 0,86** sau khi sửa nhãn
- Điểm cao trước đó là giả: mô hình nhận ra **một họ**, không nhận ra **hành vi**

*Lời nói:* đây là lý do nhóm đối chiếu đáp án với mã thật thay vì tin mô tả công khai.

## 11. Kế hoạch đánh giá (tuần 4–5)

- Chấm từng nhận định: **Đúng / Sai / Bịa / Bỏ sót** (`eval/metrics.py`), bảng "agent nói / thực tế"
- Chỉ số: Precision/Recall/F1 cho IOC, ATT&CK, hành vi; verdict; tỉ lệ bịa ≤ 5%; tỉ lệ có dẫn chứng ≥ 90%; ổn định qua 3 lần chạy ≥ 80%; YARA TPR ≥ 90%, FPR = 0; bị injection lừa 0%
- Thí nghiệm:
  1. TN1: chỉ GuardDog vs agent nhiều tool
  2. qwen2.5:3b vs 7b
  3. TN2: có / không lớp `<data>` trên 10 cặp injection
  4. Tool calling gốc của Ollama vs tự parse JSON **[cần điền: số của Phan Bảo]**
- Thời gian máy: ~8–17 phút mỗi gói với 7b trên CPU → cần chốt quy mô (số mẫu × số lần × mô hình)

## 12. Tiến độ và rủi ro

| Đã xong | Còn lại |
|---|---|
| 10 tool + vòng ReAct, chạy thật trong VM | Chạy TN1/TN2 × 3 lần |
| 80 đáp án đối chiếu mã thật | Đo TPR/FPR luật YARA trên bộ mẫu |
| ML + fuzzy đã train và đo | Chấm điểm, báo cáo cuối, video demo |
| Mốc Buổi 4 và Buổi 6 | Rà chéo đáp án (người viết đáp án ≠ người chấm) |

- Toàn repo: **343 test qua** trong VM
- Rủi ro: thời gian chạy CPU; bộ DataDog thiên về những gì GuardDog bắt được (TN1 phải ghi rõ); tập eval chỉ còn 1 mẫu reverse_shell

---

## Ghi chú khi dựng slide

- Slide 7: chụp màn hình log thật trong VM làm hình minh hoạ; không chiếu mã mẫu độc nguyên văn, chỉ trích 1–2 dòng đã có trong đáp án.
- Không đưa mật khẩu zip mẫu, API key hay token lên slide.
- Báo cáo cuối phải ghi phần nào có AI hỗ trợ (CLAUDE.md mục 11); slide có thể thêm 1 dòng ở slide 12.
