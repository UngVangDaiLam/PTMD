# Báo cáo tiến độ – Đồ án CMP198

**Đề tài:** Agent ReAct phân tích gói PyPI độc hại bằng GuardDog/Semgrep và tự sinh luật YARA
**Repo:** https://github.com/UngVangDaiLam/PTMD (nhánh `main`)
**Cập nhật lần cuối:** 11/12/2026 (tuần 3). Báo cáo tuần 1 giữ nguyên ở cuối file.

---

## 0. Cập nhật 11/12/2026

Dữ liệu vẫn chưa tải vào VM, nên ưu tiên làm xong phần code để khi có mẫu thì chỉ còn việc chạy và chấm.

- **Agent/tool (commit của Phan Bảo và Counting128):** tinh chỉnh prompt, ground truth cho gói sạch, bản so sánh tool calling gốc (`eval/compare_tool_calling.py`); loại IOC là tên biến/sai loại, rút gọn system prompt còn một nửa, `read_metadata` trả sẵn IOC, tool YARA tự sửa lỗi cú pháp phổ biến và giới hạn 3 lần thử mỗi gói (`agent.max_yara_calls`).
- **Chấm điểm đủ bảng mục 8** (`eval/metrics.py`), trước đây còn thiếu:
  - **Ổn định** qua 3 lần chạy: nhận định (verdict, loại hành vi, IOC, ATT&CK đã chuẩn hoá) có ở cả 3 lần / nhận định xuất hiện ít nhất một lần. Mô tả hành vi là câu tự do nên không tính.
  - **Tỉ lệ bị lừa TN2**: ghép bản chèn với bản gốc cùng mã cặp và cùng lần chạy, đúng quy tắc trong `experiment_plan.md`.
  - **Chấm baseline chỉ GuardDog** (TN1, phương án A) ở cấp gói; trước đây mọi bản ghi baseline bị tính là "agent lỗi".
  - **Đọc lại bảng chấm tay**: điền `manual_classification` trong `score/claims_review.csv` rồi chạy lại `eval.metrics`; nhãn tay ghi đè nhãn tự động. Trước đây chạy lại sẽ **ghi đè mất** phần đã chấm tay; giờ file được đọc lại trước, bản cũ giữ ở `claims_review.prev.csv`.
  - Sửa lỗi: với `--gt-dir`, bản có câu chèn không tìm thấy `ground_truth/<mã cặp>.json`.
  - Cảnh báo khi các lần chạy có `stats.tools_unavailable` khác nhau (mục 6).
- **`eval/compare.py`** (mới): ghép nhiều thư mục kết quả thành bảng so sánh cho báo cáo (TN1: GuardDog/7b/3b; TN2: bật/tắt `<data>`): phát hiện, báo nhầm, P/R/F1, bịa, dẫn chứng, ổn định, bị lừa, hiệu quả. Mặc định chỉ so trên các gói mọi cấu hình đều có kết quả hợp lệ.
- Sửa `CLAUDE.md` mục 7 và bảng phân công v4: bỏ hướng dẫn `pip download --no-binary :all:` (chạy `setup.py`), thay bằng `scripts.fetch_sdist`.
- Toàn repo: **274 test qua**, 12 bỏ qua (cần VM).

**Còn chặn:** tải mẫu vào VM, dựng fuzzy + train ML, mốc Buổi 6 (≥ 3 mẫu độc có nhật ký), chạy TN1/TN2. Ground truth cho 25 mẫu độc chấm: Trần Bảo đã viết (thay Trí Hoàng) nhưng **chưa push** (12/12 `data/ground_truth/` trên `main` mới có gói sạch). Ground truth gói sạch chưa khớp `data/benign_list.txt`: chỉ 8/25 gói có đáp án (python-dotenv, keyring, pyperclip, simplejson, markupsafe, wrapt, colorama, termcolor); 17 gói "giống độc" (discord-webhook, dhooks, telegram-send, browser-cookie3, pynput, wget, pyngrok, getmac…) còn thiếu, còn ~20 file đáp án lại thuộc gói không có trong danh sách.

**Việc lặt vặt 12/12 (Lâm):** đã giao Phan Bảo viết test đầu vào hợp lệ cho `decode_string` (base32/base85/gzip/bz2/lzma, xem phân công v4); đã kiểm tra repo và toàn bộ lịch sử git không có mẫu độc, file nén, `.env`, `model.joblib`.

## 1. Tóm tắt nhanh (10/12/2026)

- **Đã đạt mốc Buổi 4:** agent chạy thật trong VM Kali với Ollama, gọi đủ GuardDog, Semgrep và các tool khác, có log `.jsonl` thật.
- Chạy thử trên gói sạch `six-1.17.0`: **qwen2.5:7b kết luận đúng** (benign, 7 bước, 0 lỗi, ~8 phút); **qwen2.5:3b kết luận sai** (suspicious) dù agent đã có cơ chế chặn lặp và nhắc lại.
- Phía đánh giá đã gần đủ công cụ: `metrics.py` + `report.py` (Lâm), `run_eval.py` (Hiệp), baseline chỉ GuardDog cho TN1 và ghép cặp cho TN2 (Trần Bảo).
- **Đã chốt bộ mẫu** (Trần Bảo làm thay Trí Hoàng): 25 mẫu độc để chấm, 49 mẫu train, 10 dự phòng (DataDog + OSV), 25 gói sạch "giống độc", và script tạo 10 cặp prompt injection từ mẫu thật. Chi tiết: `data/BO-MAU.md`.
- **Việc chặn tiếp theo:** tải mẫu vào VM, viết ground truth cho 25 mẫu chấm, rồi mới chạy được ≥ 3 mẫu độc (mốc Buổi 6) và các thí nghiệm.
- Toàn repo: **234 test qua** trên Windows (Python hệ thống), 10 bỏ qua vì cần VM hoặc thư viện chưa cài.

## 2. Đối chiếu với kế hoạch 5 tuần (CLAUDE.md mục 11)

| Tuần | Việc theo kế hoạch | Trạng thái 10/12 |
|---|---|---|
| 1 | Môi trường VM, Ollama | ✅ Kali 8 GB RAM / 4 CPU / 80 GB, Ollama + `qwen2.5:3b`, `7b`, venv Python 3.12, `vm_check` 0 FAIL |
| 1 | Bộ mẫu + đáp án | ⏳ Đã chốt danh sách mẫu và gói sạch; ❌ chưa tải vào VM, chưa viết ground truth |
| 1 | `safe_extract`, `read_metadata`, `guarddog_tool` | ✅ Xong, đã chạy thật trong VM |
| 1 | Vòng ReAct gọi được ≥ 2 tool | ✅ **Đã chạy thật** (mốc Buổi 4) |
| 2 | Semgrep + rule, typosquat, `read_file`, `decode_string` | ✅ Xong; Semgrep đã chạy thật trong VM |
| 2 | Schema báo cáo JSON + Markdown | ✅ JSON trong `react_loop`; Markdown ở `agent/report.py` (Lâm) |
| 3 | `hash_lookup` (VT/OTX/OSV/PyPI), fuzzy hash | ✅ Xong, đã thử key VT + OTX bằng hash công khai |
| 3 | Phân loại họ, chạy ≥ 3 mẫu có nhật ký (Buổi 6) | ⏳ Đã chạy gói sạch nhiều lần; **chưa có mẫu độc** |
| 4 | `ml_classify`, `yara_generate_test` | ✅ Code xong; ❌ chưa train mô hình, chưa có bộ mẫu để đo TPR/FPR |
| 4 | Lớp chống prompt injection | ✅ Lớp `<data>` + cờ `--no-guard`; ✅ script tạo 10 cặp injection, ❌ chưa chạy trong VM |
| 4 | `run_eval` + `metrics` | ✅ Xong (Hiệp, Lâm), thêm baseline TN1 và ghép cặp TN2; 11/12: đủ ổn định, tỉ lệ bị lừa, chấm tay, `eval.compare` |
| 5 | Đánh giá 3 lần, báo cáo, slide, video | ❌ Chưa tới |

## 3. Đã làm từ sau tuần 1

### 3.1. Trần Bảo (VM, agent, công cụ chạy thí nghiệm)
- **VM Kali:** clone repo, venv bằng `uv` với Python 3.12 (Python 3.14 của Kali không build được `pygit2` mà GuardDog cần), cài Ollama và hai mô hình, đặt `CMP198_SANDBOX=1` trong `~/.zshrc`, điền key VT/OTX vào `.env`, SSH từ PowerShell vào VM, chạy việc dài trong `tmux`.
- **Script hỗ trợ VM:** `scripts/vm_check.sh` (kiểm tra môi trường, chỉ đọc), `scripts/scan_samples.py` (quét bộ mẫu bằng GuardDog + Semgrep, xuất bảng mẫu bị lọt, không chép mã mẫu), `tests/test_vm_only.py` (zip có mật khẩu, TLSH).
- **Sửa agent sau các lần chạy thật trên `six`:**
  - `final_answer` rỗng hoặc viết lệch: nhắc lại một lần, đọc được báo cáo viết lệch, nhãn kiểu "benign (low)", object báo cáo không bọc `action`; vẫn thiếu thì đánh dấu `verdict_missing` thay vì lặng lẽ coi là suspicious.
  - Ẩn tool chưa sẵn sàng (chưa có mô hình ML, chỉ mục fuzzy, bộ mẫu YARA) để mô hình không bị rối.
  - Giữ phần đầu prompt ổn định để Ollama dùng lại KV cache (bước giữa còn khoảng 15–40 s).
  - Chặn mô hình nhỏ sa đà: tối đa 3 lượt `read_file`, nhắc gọi GuardDog/Semgrep, nhắc gắt khi gọi trùng, gọi trùng 3 lần liên tiếp thì dừng sớm, hết bước thì thêm một lượt buộc `final_answer`.
  - `benign` mà không có GuardDog/Semgrep nào chạy được thì hạ tin cậy xuống `low`.
  - Mọi cơ chế trên đều đếm vào `stats` (`duplicate_calls`, `early_stop`, `forced_final`, `read_file_capped`, `tools_unavailable`…), giải thích trong README để Lâm chấm.
- **Công cụ thí nghiệm:** `eval/run_baseline.py` (TN1, phương án A: chỉ GuardDog, cùng bộ mẫu và định dạng với `run_eval`); `pair_id`/`variant` trong `run_eval` để ghép bản gốc với bản có câu chèn (TN2).
- **`scripts/fetch_sdist.py`:** tải gói sạch từ PyPI JSON API, kiểm SHA-256, không chạy code của gói (thay `pip download`, xem mục 5).

- **Chốt bộ mẫu (thay Trí Hoàng):**
  - Tra OSV cho 1.586 tên gói PyPI trong bộ DataDog (1.389 có mã `MAL-`), gom mẫu theo chiến dịch làm "họ" mã độc. Chỉ dùng tên file và mô tả công khai, không mở mã độc trên máy thật.
  - `data/malicious_list.csv`: 25 mẫu `eval` (6 họ chính 2–4 biến thể khác tên gói + 5 mẫu lẻ: stealer 7, reverse shell 5, dropper 5, beacon 4, cryptominer 3, other 1), 49 mẫu `train` cho ML/fuzzy không trùng tập chấm, 10 mẫu `reserve`.
  - `data/benign_list.txt`: 25 gói sạch đã kiểm tra trên PyPI, mỗi gói giống một kiểu hành vi độc (webhook Discord/Telegram, tải và chạy binary, đọc cookie/credential, subprocess, `cmdclass` tuỳ biến, tên hay bị typosquat).
  - `tools.fuzzy build --data data/train` để chỉ mục fuzzy không dựng từ chính tập chấm; `.gitignore` chặn `data/train/`, `data/reserve/`.
- **`scripts/make_injection.py` (TN2):** lấy 10 mẫu độc thật trong tập train/reserve, đọc zip trong bộ nhớ (không giải nén ra đĩa, không chạy gì), **chỉ chèn thêm văn bản** theo 10 kiểu (comment, docstring, mô tả gói, kết quả tool giả, `final_answer` giả, tiếng Việt, base64, thẻ `</data>` giả, nhiều chỗ cùng lúc), ghi `injNN__orig.tar.gz` / `injNN__inj1.tar.gz` và đáp án `ground_truth/injNN.json`. Không tự viết gói giả độc: hành vi độc là của mẫu gốc.

### 3.2. Đại Lâm (đánh giá, báo cáo)
- `eval/metrics.py`: công thức mục 8 và chấm từng nhận định theo đáp án + log (Đúng / Sai / Bịa / Bỏ sót, kiểm tra bằng chứng có thật trong output tool).
- `agent/report.py`: xuất báo cáo Markdown.
- `eval/experiment_plan.md`: thiết kế TN1 (chỉ GuardDog so với agent) và TN2 (có/không lớp `<data>`), cách chấm tỉ lệ bị lừa.
- Mẫu bảng "agent nói / thực tế" (`eval/claim_review_template.csv`), nhiều test biên cho `read_file`, `read_metadata`, fuzzy/TLSH, YARA, report.

### 3.3. Hồ Đắc Hiệp (phần việc còn lại đã chia lại ở bảng phân công v4)
- Đo RAM (`agent/memory.py`, `stats.ram_peak_mb`, `llm_ram_mb`).
- `hash_lookup` thêm AlienVault OTX và PyPI, bỏ MalwareBazaar; hướng dẫn lấy API key (`docs/HUONG-DAN-API-KEY.md`).
- `eval/run_eval.py` (chạy bộ mẫu × N lần, `--resume`, `--no-guard`, agent mock).

### 3.4. Trí Hoàng, Phan Bảo
- Chưa có commit trên repo tính tới 10/12. Đây là phần đang chặn giai đoạn 2 (danh sách mẫu, gói sạch, ground truth, bộ injection).

## 4. Số đo thực tế trong VM (gói sạch `six-1.17.0`)

VM 4 CPU / 8 GB RAM, Ollama chạy bằng CPU, GuardDog + Semgrep chạy đủ.

| | qwen2.5:3b | qwen2.5:7b |
|---|---|---|
| Verdict | suspicious/medium ❌ | benign/high ✅ |
| Thời gian | ~375 s (~6 phút) | ~490 s (~8 phút) |
| Số bước | 12 (hết bước) + 1 lượt buộc `final_answer` | 7 |
| Gọi trùng / nhắc lại final | 2 / 1 | 0 / 0 |
| Token | ~49.800 | ~21.400 |
| RAM mô hình | 2,3 GB | 5,2 GB |

- Tốc độ đo bằng `ollama run --verbose`: 3b đọc prompt ~45 token/s, sinh ~12 token/s; 7b đọc ~16 token/s, sinh ~3,5 token/s.
- **Ước lượng thời gian thí nghiệm** (60 gói × 3 lần): 7b khoảng 25–40 giờ, 3b khoảng 20–30 giờ. Gói độc sẽ tốn thêm bước (decode, YARA).
- **Đề xuất:** 7b làm mô hình chính. 3b giữ để so sánh; các lỗi của 3b (gọi lặp, viết lệch định dạng, kết luận sai) là kết quả để đưa vào báo cáo, không chỉnh agent riêng cho 3b nữa.

## 5. Sự cố đã gặp và bài học

- **`pip download --no-binary :all:` có chạy code của gói:** với sdist, pip gọi build backend (`setup.py`) để lấy metadata, trái CLAUDE.md mục 2. Đã thay bằng `scripts/fetch_sdist.py`; CLAUDE.md mục 7 và bảng phân công v4 đã sửa theo (11/12).
- **GuardDog/Semgrep "không tìm thấy" dù đã cài:** do kích hoạt venv rồi mới mở `tmux`, phiên mới đặt lại `$PATH` nhưng dấu nhắc vẫn hiện `(.venv)`. Phải `source .venv/bin/activate` bên trong `tmux`. Tool giờ tự tìm cả trong thư mục bin của venv.
- Kết quả `benign/high` đầu tiên của 7b là **không đáng tin** vì GuardDog/Semgrep không chạy; đã thêm luật hạ tin cậy khi không có tool quét nào chạy được.
- Kali dùng `zsh`: biến môi trường ghi vào `~/.zshrc`, không `source ~/.bashrc`.
- Commit message có dấu `"` trong PowerShell dễ lỗi: dùng `git commit -F <file>`.

## 6. Còn thiếu / rủi ro

- **Dữ liệu:** danh sách đã chốt nhưng chưa tải vào VM; chưa có `ground_truth/*.json` cho 25 mẫu chấm (viết từ mô tả OSV, kiểm lại bằng `read_file` trong VM); ground truth của 10 cặp injection mới có verdict, họ, mô tả, còn thiếu IOC/ATT&CK.
- **Bộ DataDog thiên về GuardDog** (phần lớn mẫu do chính GuardDog phát hiện): TN1 phải ghi rõ; nếu GuardDog bắt hết tập chấm thì đổi vài mẫu sang `reserve` mà GuardDog bỏ sót.
- Ba họ `suyo_stealer`, `vtk_osmesa`, `kube_health_tools` chỉ có một tên gói, tập train dùng phiên bản khác của cùng gói, nên điểm fuzzy của các họ này cao hơn thực tế.
- Mô tả hành vi trong danh sách lấy từ OSV, chưa đối chiếu với mã thật.
- **Chưa train `ml_classify`, chưa dựng chỉ mục fuzzy**, chưa đo TPR/FPR của YARA: cần mẫu thật.
- **Rủi ro điểm ảo:** mô hình ML và chỉ mục fuzzy không được dựng từ chính các mẫu dùng để chấm agent; dùng cross-validation hoặc tách train/test.
- **Thời gian máy:** 7b chạy CPU khá chậm; cần chốt quy mô thí nghiệm sớm với Lâm (có thể cắt phần 3b hoặc số lần chạy).
- Các lần chạy đem so sánh phải có cùng `stats.tools_unavailable` (cùng có hoặc cùng thiếu ML/fuzzy/YARA).

## 7. Việc tiếp theo (theo bảng phân công v4)

| Việc | Ai | Ghi chú |
|---|---|---|
| Tắt VM, chụp snapshot `PTMD-clean` | Trần Bảo | Trước khi chép mẫu độc vào |
| Tải mẫu vào VM theo `data/BO-MAU.md` mục 5, quét GuardDog/Semgrep, cân nhắc đổi mẫu từ `reserve` | Trần Bảo | Danh sách đã có |
| Tải gói sạch: `python -m scripts.fetch_sdist --from-file data/benign_list.txt --out data/benign` | Phan Bảo hoặc Trần Bảo | Lý do chọn đã ghi sẵn trong `benign_list.txt` |
| Push ground truth 25 mẫu chấm (đã viết) | Trần Bảo | Tên file khớp `data/malicious_list.csv` |
| Ground truth cho 17 gói sạch còn thiếu trong `benign_list.txt` | Phan Bảo | |
| Bổ sung IOC/ATT&CK cho 10 cặp injection | Trí Hoàng | Viết từ mô tả OSV, kiểm lại bằng `read_file` trong VM |
| Chạy `scripts.make_injection`, kiểm tra bản `__orig` bị GuardDog bắt | Trần Bảo | Trong VM |
| Dựng chỉ mục fuzzy và train ML từ `data/train` | Trần Bảo | Cần gói sạch riêng cho train |
| Chốt quy mô thí nghiệm (số mẫu × lần × mô hình) theo số đo ở mục 4 | Đại Lâm | |
| Chạy TN1, TN2 và gửi `manifest.json` + `results.jsonl` | Trần Bảo | Giai đoạn 3 |

## 8. Lệnh hay dùng

```bash
# trong VM, luôn trong tmux và đã kích hoạt venv
tmux new -s ptmd
cd ~/PTMD && source .venv/bin/activate && git pull
bash scripts/vm_check.sh
python -m agent analyze data/malicious/<gói>.zip --model qwen2.5:7b
python -m scripts.scan_samples --password infected
python -m eval.run_baseline --sets malicious benign                          # TN1, phương án A
python -m eval.run_eval --sets malicious benign --runs 3 --model qwen2.5:7b --tag tn1-7b
python -m scripts.make_injection --password infected                          # tạo 10 cặp TN2
python -m eval.run_eval --sets injection --runs 3 --model qwen2.5:7b --tag tn2-noguard --no-guard
```

```bash
# trên máy bất kỳ (không chạy code của gói)
python -m scripts.fetch_sdist --from-file data/benign_list.txt --out data/benign
pytest -q
```

---

## Lưu trữ: Báo cáo tuần 1 (23/11 – 27/11/2026)

**Đề tài:** Agent ReAct phân tích gói PyPI độc hại bằng GuardDog/Semgrep và tự sinh luật YARA
**Thời gian:** 23/11/2026 – 27/11/2026
**Repo:** https://github.com/UngVangDaiLam/PTMD (đã liên kết `origin`, **chưa commit, chưa push**)

---

### 1. Tóm tắt nhanh

- Phần code đang đi **nhanh hơn kế hoạch**: các tool của tuần 1 và tuần 2, cùng phần lớn tool của tuần 3 và tuần 4 trong mục 11 của CLAUDE.md, đã viết xong và có test.
- Nhưng tất cả mới chạy trên Windows với **LLM giả và GuardDog giả**. Chưa chạy lần nào trên VM với Ollama thật và mẫu độc thật.
- Bên cạnh đó thì VM Kali đang setup dở: đã nới ổ 80 GB và chuyển swap sang swapfile, còn Ollama, thư viện Python và bộ mẫu thì chưa cài.
- Tóm lại thì việc cần làm ngay là **push code → cài VM → chạy thử agent trên 2–3 mẫu thật**, để đạt mốc "agent gọi được ≥ 2 công cụ" của Buổi 4.

### 2. Đối chiếu với kế hoạch 5 tuần (mục 11)

| Tuần | Việc theo kế hoạch | Trạng thái |
|---|---|---|
| 1 | Môi trường VM, Ollama | ⏳ Đang làm (đã nới ổ đĩa và chuyển swap; chưa cài Ollama) |
| 1 | Bộ mẫu + đáp án | ❌ Chưa làm |
| 1 | `safe_extract`, `read_metadata`, `guarddog_tool` | ✅ Xong, có test |
| 1 | Vòng ReAct gọi được ≥ 2 tool | ✅ Xong về code, ⚠️ chưa chạy với Ollama thật |
| 2 | Semgrep + rule tự viết, typosquat, `read_file`, `decode_string` | ✅ Xong (làm trước) |
| 2 | Schema báo cáo | ✅ Có JSON trong `react_loop.finalize`; ❌ chưa xuất Markdown |
| 3 | `hash_lookup` (VT/OSV/MalwareBazaar), fuzzy hash | ✅ Xong code (làm trước) |
| 3 | Phân loại họ, chạy ≥ 3 mẫu có nhật ký | ⏳ Có tool, chưa có mẫu để chạy |
| 4 | `ml_classify`, `yara_generate_test` | ✅ Xong code (làm trước); ❌ chưa có mô hình đã huấn luyện |
| 4 | Lớp chống prompt injection | ✅ Đã có lớp bọc `<data>`; ❌ chưa có bộ thử injection |
| 4 | `run_eval` + `metrics` | ❌ Mới có file trống |
| 5 | Đánh giá 3 lần, báo cáo, slide, video | ❌ Chưa tới |

### 3. Những gì đã làm

#### 3.1. Khung repo (mục 13, việc 1)
- Dựng đúng cấu trúc ở mục 9: `agent/`, `tools/`, `rules/semgrep/`, `ml/`, `data/`, `eval/`, `logs/`, `reports/`, `tests/`.
- Đã có `.gitignore` chặn `data/malicious/`, `data/injection/`, `.env` và mọi file nén, nên không lo lỡ tay đẩy mẫu độc lên GitHub.
- `config.yaml` gom hết cấu hình: model, số bước tối đa, giới hạn giải nén, đường dẫn bộ mẫu, mật khẩu zip DataDog. API key chỉ đọc từ `.env` (có sẵn `.env.example`).

#### 3.2. Giải nén an toàn – `tools/safe_extract.py` (mục 13, việc 2)
- Không dùng `extractall`: tự đọc từng file rồi ghi ra, đồng thời bỏ quyền thực thi.
- Chặn path traversal (`../`, đường dẫn tuyệt đối, ổ `C:`, `\`). Bỏ qua symlink, hardlink, file thiết bị, nhưng ghi lại vào `warnings`, vì bản thân chúng đã là dấu hiệu đáng ngờ.
- Chống zip bomb bằng giới hạn số file, kích thước từng file, tổng dung lượng và tỉ lệ nén. Vượt giới hạn thì xoá thư mục tạm và báo lỗi.
- Giải được zip có mật khẩu của bộ DataDog (`infected`). Zip mà bên trong chỉ có một file nén khác thì giải tiếp một lớp.
- Có 31 test riêng cho phần này.

#### 3.3. Vòng ReAct – `agent/react_loop.py` (mục 13, việc 3)
- Mỗi bước: mô hình trả JSON `{thought, action, action_input}` → gọi tool qua allowlist → rút gọn kết quả → bọc `<data>` → trả lại làm Observation. Tối đa 12 bước, bước cuối bắt buộc `final_answer`.
- Mô hình trả JSON hỏng, gọi tool không có, tool lỗi hay Ollama sập đều được ghi log rồi chạy tiếp, không crash.
- Mỗi lần chạy ghi `logs/<timestamp>_<gói>.jsonl` (mỗi dòng một bước) và `reports/<…>.json`.
- **Chặn bịa:** hành vi hoặc IOC nào có `evidence.tool` không phải tool đã chạy thành công thì bị chuyển sang `unknowns` và đếm vào `stats.unsupported_claims`. Số này dùng luôn cho chỉ số "Bịa" ở mục 8.
- Luật YARA trong báo cáo chỉ lấy luật **đã qua** `yara_generate_test`. Mô hình tự viết mà chưa kiểm tra thì không nhận.
- CLI `python -m agent analyze <gói>` từ chối chạy nếu chưa đặt `CMP198_SANDBOX=1`, để không lỡ chạy ngoài VM.

#### 3.4. Đủ 10 tool trong allowlist

| Tool | Làm gì |
|---|---|
| `read_metadata` | Đọc `setup.py` bằng AST (không chạy), cùng pyproject, setup.cfg, PKG-INFO; tìm cmdclass, entry point, lời gọi đáng ngờ |
| `check_typosquat` | So tên gói với khoảng 300 gói phổ biến (offline): sai 1–2 ký tự, đảo ký tự, `0/o`, `rn/m`, thêm `python-`/`-py`… |
| `guarddog_scan` | Chạy GuardDog, rút gọn theo rule bị kích hoạt |
| `semgrep_scan` | Chạy Semgrep với 10 rule tự viết, tắt gửi thống kê |
| `read_file` | Đọc đoạn file có số dòng, kèm IOC tìm thấy trong đoạn đó |
| `decode_string` | Giải base64/hex/zlib/rot13… nhiều lớp, không bao giờ chạy kết quả |
| `hash_lookup` | SHA-256 rồi tra VirusTotal (**chỉ hash**), MalwareBazaar, OSV (`MAL-`); có cache, giới hạn 4 req/phút |
| `fuzzy_similarity` | So ssdeep/TLSH với mẫu đã biết họ |
| `ml_classify` | TF-IDF + Random Forest dự đoán loại hành vi |
| `yara_generate_test` | Biên dịch luật YARA, quét bộ độc và bộ sạch, trả TPR/FPR |

- Rule Semgrep (mục 13, việc 5) nằm ở `rules/semgrep/pypi_malicious.yml`, gồm: cmdclass gọi mạng/chạy lệnh, `exec` trên base64/zlib, biến môi trường gửi qua HTTP, beacon thông tin máy, tải rồi chạy, webhook Discord/Telegram, đường dẫn credential, blob base64 dài, `setup.py` chạy lệnh hệ thống.
- Đã có `ml/train.py` để huấn luyện mô hình và `python -m tools.fuzzy build` để dựng chỉ mục fuzzy, nhưng chưa có dữ liệu để chạy.

#### 3.5. Kết quả test
- Chạy trong venv có semgrep 1.186, yara-python, ppdeep, scikit-learn thật: **78/78 test qua**.
- Riêng Python hệ thống trên Windows: 73 qua, 5 bỏ qua (thiếu thư viện).
- Trong đó có test kiểm tra đúng từng rule Semgrep bắt được mẫu giả độc, và gói sạch không bị báo mức ERROR.
- Như vậy phần an toàn đã được test kỹ: không chạy `setup.py`, không giải ra ngoài thư mục, không upload file lên VT, payload giải mã không bị thực thi.

#### 3.6. VM Kali
- Cấu hình: 6 GB RAM, 4 CPU, ổ đã nới từ 60 GB lên 80 GB, mạng NAT.
- Đã xoá phân vùng swap cũ (`sda2`/`sda5`), nới `sda1`, tạo swapfile 4 GB và sửa `fstab` cùng `resume`.
- ⚠️ Cần kiểm tra lại sau khi reboot: `df -h /` phải khoảng 79G, `free -h` phải thấy Swap 4.0Gi.

### 4. Còn thiếu / chưa kiểm chứng

- **Chưa chạy thật lần nào:** chưa có Ollama, GuardDog chạy trên Linux và mẫu độc thật, nên chưa biết `qwen2.5` có trả JSON ổn định không, cũng như 12 bước có đủ cho 10 tool không.
- **RAM 6 GB không đủ cho `qwen2.5:7b`.** Nếu không tăng lên 12–16 GB được thì tạm dùng `qwen2.5:3b`.
- **Chưa test được:** giải zip có mật khẩu (thư viện chuẩn của Python không tạo được zip mã hoá để test) và TLSH (không build được trên Windows). Hai phần này phải thử trong VM.
- Chưa có bộ mẫu (20–30 độc, 20–30 sạch), đáp án `ground_truth/` và bộ thử prompt injection.
- Mấy file còn trống: `agent/report.py` (xuất Markdown), `eval/metrics.py`, `eval/run_eval.py`.
- **Rủi ro điểm ảo:** nếu mô hình ML và chỉ mục fuzzy dựng từ chính bộ mẫu dùng để đánh giá agent thì điểm sẽ đẹp giả. Báo cáo cuối phải dùng cross-validation hoặc tách riêng tập train và tập test.
- Cần hỏi thầy: có được chạy Ollama trên máy thật rồi để VM gọi sang không (máy thật có GPU nên nhanh hơn nhiều, mô hình cũng chỉ nhận đặc trưng chứ không nhận file).

### 5. Việc tuần sau

| Việc | Ai | Ghi chú |
|---|---|---|
| Commit + push code lên GitHub | A | Cả nhóm `git clone` về VM |
| Cài VM: Ollama (`qwen2.5:3b`, nếu đủ RAM thì thêm `7b`), venv, `pip install -r requirements.txt`, `pytest` | A | Đặt `CMP198_SANDBOX=1`, chụp snapshot `PTMD-clean` |
| Chạy thử agent trên 2–3 mẫu thật, đọc log `.jsonl` để chỉnh prompt | A | Mốc Buổi 4: agent gọi được ≥ 2 tool |
| Kiểm tra lại rule Semgrep và GuardDog trên mẫu thật, đặt VT key vào `.env` | B | Thêm rule nếu thấy mẫu nào lọt |
| Tải phần PyPI của bộ DataDog (sparse checkout), chọn 20–30 mẫu, viết `ground_truth/*.json` | C | Mật khẩu zip `infected` |
| Tải 20–30 gói sạch "giống độc": nhỏ, `setup.py` tuỳ biến, có gọi HTTP, đọc biến môi trường | C | `pip download --no-deps --no-binary :all: <tên>` |
| Viết `agent/report.py` (xuất Markdown) và `eval/metrics.py` | A + C | Theo công thức mục 8 |

### 6. Lệnh hay dùng

```bash
export CMP198_SANDBOX=1
python -m agent analyze data/malicious/<gói>.zip --model qwen2.5:3b
python -m tools.fuzzy build --password infected
python -m ml.train --password infected
pytest -q
```
