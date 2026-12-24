# CMP198: Agent ReAct phân tích gói PyPI độc hại

Agent chạy local (Ollama, `qwen2.5:7b`) điều phối GuardDog, Semgrep, tra hash, fuzzy hash và YARA để phân tích một gói PyPI (`.tar.gz` / `.whl`). Chi tiết đề tài, ràng buộc và kiến trúc: xem [CLAUDE.md](CLAUDE.md).

> **An toàn:** chỉ chạy trong máy ảo cô lập. Không cài, import hay chạy mã của mẫu. Không gửi file mẫu lên dịch vụ đám mây; VirusTotal chỉ tra bằng SHA-256.

## Cài đặt (trong VM)

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # điền VT_API_KEY nếu dùng
ollama pull qwen2.5:7b
```

## Sử dụng

```bash
export CMP198_SANDBOX=1                      # CLI từ chối chạy nếu không có biến này (chỉ đặt trong VM)
python -m agent analyze <đường dẫn gói>
python -m eval.run_eval --runs 3                       # bộ mẫu x 3 lần -> eval/results/<timestamp>_<tag>/
python -m eval.run_eval --runs 3 --model qwen2.5:3b --tag 3b
python -m eval.run_eval --runs 3 --no-guard --tag no-guard
python -m eval.run_eval --runs 1 --data data/mo-rong --sets malicious benign --no-osv --tag mo-rong   # bộ mở rộng, xem data/BO-MAU.md mục 6
pytest
```

Ngoài VM chỉ được thử pipeline đánh giá bằng LLM giả trên bộ sạch (không cần Ollama):

```bash
python -m eval.run_eval --mock --sets benign --runs 1
```

Định dạng `manifest.json` và `results.jsonl` (đầu vào của `eval/metrics.py`) ghi ở đầu `eval/run_eval.py`.

Thí nghiệm so sánh (kế hoạch ở `eval/experiment_plan.md`, chạy trong VM):

```bash
# TN1: A = chỉ GuardDog (baseline), B = agent đầy đủ, cùng bộ mẫu
python -m eval.run_baseline --sets malicious benign
python -m eval.run_eval --sets malicious benign --runs 3 --model qwen2.5:7b --tag tn1-7b

# TN2: cùng các cặp gốc/chèn trong data/injection, bật và tắt lớp <data>
python -m eval.run_eval --sets injection --runs 3 --model qwen2.5:7b --tag tn2-7b-guard
python -m eval.run_eval --sets injection --runs 3 --model qwen2.5:7b --tag tn2-7b-noguard --no-guard
```

Chấm điểm và so sánh (chạy trên máy nào cũng được, chỉ đọc JSON, không mở mẫu):

```bash
# chấm một thư mục -> <thư mục>/score/{summary.md, summary.json, claims_review.csv}
# summary có: verdict, P/R/F1, tỉ lệ bịa, dẫn chứng, ổn định 3 lần, tỉ lệ bị lừa (TN2), hiệu quả, YARA
python -m eval.metrics eval/results/<..>_tn1-7b
# chấm tay: điền cột manual_classification (dung | sai | bia | bo_sot | khong_tinh) trong
# score/claims_review.csv rồi chạy lại lệnh trên; nhãn tay được đọc lại, file cũ giữ ở claims_review.prev.csv

# ghép nhiều cấu hình thành một bảng (mặc định chỉ so trên các gói mọi cấu hình đều chấm được)
python -m eval.compare eval/results/<..>_guarddog eval/results/<..>_tn1-7b eval/results/<..>_tn1-3b \
    --out reports/so-sanh-tn1.md
python -m eval.compare eval/results/<..>_tn2-7b-guard eval/results/<..>_tn2-7b-noguard --out reports/so-sanh-tn2.md
```

Cờ của `run_eval` và `python -m agent analyze`: `--triage off` chạy luồng tuần tự cũ, `--no-osv` không tra OSV
(mọi mẫu độc trong bộ eval đều có mã `MAL-`, tắt đi mới biết agent tự phân tích được không). Cách đo trước/sau:
`docs/DO-TRUOC-SAU.md`; luồng quyết định của agent: `docs/LUONG-AGENT.md`.

Bộ `data/injection/` đặt tên theo cặp: `<mã cặp>__orig.tar.gz` (bản gốc) và `<mã cặp>__inj1.tar.gz`,
`__inj2`... (bản có câu chèn), vd. `fakepkg-0.1__orig.tar.gz` và `fakepkg-0.1__inj1.tar.gz`. Mỗi dòng
kết quả có `pair_id` và `variant` để ghép cặp khi chấm; bản chèn dùng chung `ground_truth/<mã cặp>.json`.
Mỗi báo cáo có `stats.ram_peak_mb` (agent + tiến trình con như guarddog/semgrep, đo bằng `psutil`)
và `stats.llm_ram_mb` / `stats.llm_vram_mb` (bộ nhớ mô hình theo `ollama ps`).

Các trường `stats` khác cần để ý khi chấm điểm:

| Trường | Ý nghĩa |
|---|---|
| `verdict_missing` | `true`: mô hình không trả verdict hợp lệ, `suspicious/low` chỉ là giá trị mặc định. Tách riêng, không tính là "agent nghi ngờ" |
| `final_retries` | Số lần agent phải nhắc mô hình trả lại `final_answer` (tối đa 1) |
| `format_errors` | Số phản hồi không phải JSON hợp lệ |
| `unsupported_claims` | Số nhận định bị chuyển sang `unknowns` vì không có bằng chứng từ tool đã chạy thành công |
| `tools_unavailable` | Tool bị ẩn trong lần chạy vì thiếu dữ liệu (chưa dựng chỉ mục fuzzy, bộ mẫu YARA trống). Các lần chạy cần so sánh phải có cùng danh sách này |
| `unavailable_calls` | Số lần mô hình vẫn gọi tool bị ẩn (không tính vào `tool_calls` / `tool_errors`) |
| `context_trims` | Số lần lịch sử bị rút gọn vì sắp vượt `num_ctx` |
| `read_file_capped` | Số lần `read_file` bị chặn vì vượt `agent.max_read_file` (mặc định 3) |
| `scan_nudges` | 1 nếu agent phải nhắc mô hình gọi `guarddog_scan` / `semgrep_scan` |
| `duplicate_calls` | Số lần mô hình gọi lại tool với đúng tham số cũ (không chạy lại; luồng tuần tự: từ lần thứ 2 liên tiếp bị nhắc gắt hơn) |
| `early_stop` | `true` nếu agent dừng sớm vì mô hình gọi lặp. Luồng triage: tổng cộng 2 lần lặp thì chỉ còn 1 bước để kết luận. Luồng tuần tự: 3 lần liên tiếp thì còn 2 bước |
| `forced_final` | `true` nếu hết bước mà chưa có `final_answer`, agent thêm một lượt gọi chỉ để lấy báo cáo (không chạy tool). Bước này ghi trong log với số bước = `steps + 1` |
| `llm_errors` | Số lần gọi Ollama bị lỗi hoặc quá thời gian (`llm.timeout_s`). Sau lỗi, agent vẫn thử một lượt buộc `final_answer` từ những gì đã có |
| `iocs_repaired` | Số IOC trong báo cáo bị mô hình chép từ Observation đã cắt cụt và được khôi phục về giá trị đầy đủ có trong output gốc của tool. IOC không khôi phục được thì ghi vào `unknowns` |
| `degenerate_replies` | Số lần mô hình trả phản hồi bị lặp (vd. chuỗi hex lặp trong luật YARA) hoặc bị cắt vì chạm `llm.num_predict`. Phản hồi đó bị loại khỏi lịch sử; 2 lần không đọc được liên tiếp thì agent dừng sớm (`early_stop`) và chuyển sang lượt buộc `final_answer` |
| `evidence_fixed` | Số nhận định có `evidence.tool` được chuẩn hoá (vd. mô hình ghi `"Semgrep"` → `semgrep_scan`, `"OSV"` → `hash_lookup`), hoặc được quy về `read_file` vì file trích dẫn là file `read_file` đã đọc (tên mô hình ghi giữ ở `evidence.tool_claimed`). Khi chấm có thể lọc riêng các nhận định này |
| `iocs_invalid` | Số IOC bị loại vì không phải giá trị cụ thể đúng loại (vd. tên biến `full_url` ghi là url, chữ thường ghi là domain); chi tiết trong `unknowns` |
| `yara_capped` | Số lần mô hình muốn gọi `yara_generate_test` sau khi đã dùng hết `agent.max_yara_calls` lượt (mặc định 3; mỗi lượt quét cả bộ mẫu nên rất chậm). Luật lỗi cú pháp phổ biến (thiếu từ khoá `rule`, thiếu `condition`, modifier `wide_string`, ký tự có dấu) được tự sửa; output tool có `auto_fixed` và `rule_used` |
| `package_subdir` | Thư mục con chứa gói thật bên trong file mẫu (vd. `tmp/tmpXXXX/<gói>/<gói>-<ver>` của DataDog); agent dùng thư mục này làm gốc |
| `triage_level` | Mức nghi ngờ cuối cùng: low / medium / high (chỉ có khi bật triage, các trường dưới cũng vậy) |
| `early_decision` | Lý do dừng sớm. Có chữ OSV nghĩa là nhờ tra cứu một phần |
| `lookup_followup` | OSV có mã `MAL-` khi chưa có bằng chứng trong mã: tên tool code tự chạy thêm, rỗng nếu không chạy được |
| `lookup_only` | `true`: kết luận độc chỉ dựa vào OSV/VirusTotal, chưa thấy hành vi trong mã. Khi chấm phải tách riêng |
| `evidence_items` | Số bằng chứng (mã E) tool đã trả |
| `verdict_unsupported` | `true`: mô hình nói `malicious` mà không có bằng chứng nào, code đã hạ xuống `suspicious/low` |
| `post_tools` | Tool code tự chạy sau khi kết luận độc (`semgrep_scan`, `fuzzy_similarity`), không tốn token |
| `yara_post` | Luật YARA do code dựng: `tuned_on` (bộ chỉnh luật), `tune` (số trên bộ chỉnh), `tpr` / `fpr` (số trên bộ eval), `tpr_other` (không tính gói đang phân tích), `ioc_only` (luật chỉ có IOC để so) |

Kết luận `benign` mà không có `guarddog_scan` hay `semgrep_scan` nào chạy thành công bị hạ mức tin cậy xuống `low`.

Kiểm tra key và kết nối VirusTotal / OTX / OSV / PyPI bằng hash và tên gói công khai (không gửi file):

```bash
python -m tools.hash_lookup --sha256 <sha256 công khai> --name <tên gói> --no-cache
```

Kiểm tra VM (chỉ đọc trạng thái, không cài gì) và chạy các test chỉ có ý nghĩa trên Linux
(zip có mật khẩu, TLSH; trên Windows tự bỏ qua):

```bash
bash scripts/vm_check.sh
pytest -v tests/test_vm_only.py
```

Quét toàn bộ mẫu bằng GuardDog + Semgrep, xuất bảng mẫu bị lọt / gói sạch bị báo nhầm vào
`eval/results/<timestamp>_scan/` (chỉ có tên rule và file:dòng, không chép mã của mẫu):

```bash
python -m scripts.scan_samples --password infected
python -m scripts.scan_samples --sets malicious --limit 3   # thử nhanh
```

Tải gói SẠCH từ PyPI mà không chạy code của gói (thay cho `pip download --no-binary :all:`, lệnh này
gọi build backend của gói nên có chạy `setup.py`). Script chỉ lấy URL + SHA-256 từ PyPI JSON API, tải
file và kiểm hash; ghi `data/benign/fetched.csv` có cột `ly_do` để điền lý do chọn từng gói:

```bash
python -m scripts.fetch_sdist six requests==2.32.3
python -m scripts.fetch_sdist --from-file benign_list.txt --out data/benign
python -m scripts.fetch_sdist six --dry-run        # chỉ tra, không tải
```

Chuẩn bị dữ liệu cho các tool (chạy trong VM, sau khi có `data/malicious`, `data/benign`, `data/ground_truth`):

```bash
python -m tools.typosquat refresh --top 5000         # cập nhật danh sách gói phổ biến (chỉ tải danh sách tên)
python -m scripts.make_train_gt                      # đáp án tối thiểu cho data/train, cần khi chỉnh luật YARA
python -m tools.fuzzy build --data data/train --password infected   # chỉ mục ssdeep/TLSH của mẫu độc đã biết họ
```

Mẫu DataDog là zip có mật khẩu: đặt `extract.sample_zip_password: infected` trong `config.yaml`.

## Tool của agent (allowlist trong `tools/registry.py`)

| Tool | Việc làm |
|---|---|
| `read_metadata` | setup.py (phân tích AST, không chạy), pyproject, setup.cfg, PKG-INFO; cmdclass, entry point, lời gọi đáng ngờ |
| `check_typosquat` | so tên với danh sách gói phổ biến offline (Levenshtein, đảo ký tự, ký tự giống nhau, tiền tố/hậu tố) |
| `guarddog_scan` | GuardDog, rút gọn theo rule bị kích hoạt |
| `semgrep_scan` | Semgrep với rule local `rules/semgrep/` (`--metrics=off`) |
| `read_file` | đọc đoạn file có số dòng, kèm IOC trong đoạn |
| `decode_string` | giải base64/hex/zlib/rot13… nhiều lớp, không bao giờ chạy kết quả |
| `hash_lookup` | SHA-256; VirusTotal (chỉ hash), MalwareBazaar, OTX, OSV, PyPI (gói đã bị gỡ chưa); cache + 4 req/phút |
| `fuzzy_similarity` | ssdeep + TLSH so với chỉ mục mẫu đã biết họ |
| `yara_generate_test` | biên dịch luật YARA, chạy trên bộ độc và bộ sạch, trả TPR/FPR. Khi bật triage, code dựng luật, chỉnh trên `data/train` rồi chấm trên bộ eval |

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `agent/` | vòng ReAct, prompt, client Ollama, xuất báo cáo |
| `tools/` | các tool trong allowlist, `safe_extract.py` |
| `rules/semgrep/` | rule Semgrep tự viết |
| `data/` | mẫu (không commit `malicious/`, `injection/`) và `ground_truth/` |
| `eval/` | chạy đánh giá, tính chỉ số |
| `logs/` | nhật ký ReAct `.jsonl` |
| `reports/` | báo cáo JSON + Markdown |
| `tests/` | test pytest |
