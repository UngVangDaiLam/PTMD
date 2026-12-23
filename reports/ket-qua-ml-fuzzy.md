# Kết quả `ml_classify` và `fuzzy_similarity` (13/12/2026)

> **Cập nhật 23/12/2026:** nhóm đã bỏ hẳn Random Forest (`ml_classify`), kể cả làm mốc so sánh. Các số ML dưới đây chỉ là hồ sơ cũ, không đưa vào báo cáo cuối; lệnh `ml.train` và `eval_ml_fuzzy` không còn. Phần Fuzzy vẫn dùng (`scripts/eval_fuzzy.py`).

Chạy trong VM, không dùng LLM. Mô hình và chỉ mục fuzzy dựng từ `data/train` (49 mẫu độc + 29 gói sạch),
đo trên `data/malicious` (25 mẫu độc eval) + `data/benign` (25 gói sạch eval), là các mẫu chưa thấy khi huấn luyện.
Kết quả gốc trong VM: `eval/results/20261212_124728_mlfuzzy/mlfuzzy.md`.

Lệnh:

```
python -m scripts.make_train_gt --force
python -m tools.fuzzy build --data data/train --password infected
python -m ml.train --data data/train --password infected
python -m scripts.eval_ml_fuzzy --password infected
```

## 1. Hiệu chỉnh nhãn: cross-validation trước và sau

Loại hành vi ban đầu lấy từ mô tả DataDog/OSV. Đọc mã cho thấy 2 họ bị gắn sai (chi tiết: `data/BO-MAU.md`, mục "Hiệu chỉnh nhãn"):

- `lab_artifacts_revshell` (6 train + 4 eval): chỉ gửi `dict(os.environ)` qua `urlopen`, không có shell, nên là **stealer**, không phải reverse_shell.
- `eth_auditor_stealer` (2 train + 2 eval) và `shai_hulud_worm`: tải mã rồi chạy (`node -e`, `python3 x.pyz`), nên là **downloader_dropper**, không phải stealer.

Cross-validation 3 fold trên tập train (78 mẫu, lớp `other` chỉ 1 mẫu nên bỏ khỏi CV):

| Chỉ số | Nhãn cũ | Nhãn mới |
|---|---|---|
| **Accuracy** | **0,95** | **0,86** |
| Macro F1 | 0,96 | 0,86 |
| F1 stealer | 0,88 | 0,69 |

F1 từng lớp với nhãn mới: benign 0,95 · cryptominer 1,00 · dependency_confusion_beacon 0,95 ·
downloader_dropper 0,80 · reverse_shell 0,75 · stealer 0,69.
Số mẫu train theo lớp (cũ → mới): stealer 11 → 15, downloader_dropper 13 → 15, reverse_shell 11 → 5;
beacon 10, cryptominer 3, other 1, benign 29 không đổi.

Điểm giảm vì với nhãn cũ, lớp `reverse_shell` thực chất trùng với "họ artifact-lab" (6 mẫu gần như cùng mã), nên mô hình
nhận ra họ chứ không phải hành vi. Với nhãn mới, `stealer` và `downloader_dropper` gồm nhiều họ có mã khác nhau.
CV còn lẫn biến thể cùng họ giữa các fold nên vẫn cao hơn thực tế; số ở mục 2 đáng tin hơn.

## 2. Đo trên tập eval (mẫu chưa thấy)

| Chỉ số | ML (`ml_classify`) | Fuzzy (`fuzzy_similarity`) |
|---|---|---|
| Đúng loại hành vi (50 mẫu) | **94%** (47/50) | |
| Recall "độc" (mẫu độc bị đoán ≠ benign) | **96%** (24/25) | |
| Mẫu độc có khớp | | 84% (21/25) |
| Khớp đầu đúng họ | | 80% (20/25) |
| FPR trên gói sạch | **0%** (0/25) | **0%** (0/25) |

Ma trận nhầm lẫn ML (thật → đoán):

| Thật \ Đoán | benign | cryptominer | beacon | dropper | reverse_shell | stealer |
|---|---|---|---|---|---|---|
| benign (25) | **25** | | | | | |
| cryptominer (3) | | **3** | | | | |
| dependency_confusion_beacon (4) | | | **4** | | | |
| downloader_dropper (8) | 1 | | | **7** | | |
| other (1) | | | | | | 1 |
| reverse_shell (1) | | | | | **1** | |
| stealer (8) | | | | 1 | | **7** |

## 3. Các ca sai và nguyên nhân

| Mẫu | Thật | ML | Fuzzy | Nguyên nhân |
|---|---|---|---|---|
| guardrails-ai 0.10.1 | downloader_dropper | benign (0,91) | không khớp | Gói thật lớn bị chèn một đoạn mã độc nhỏ; TF-IDF trên cả gói bị mã lành át. Họ không có mẫu train. Đây là ca agent phải dựa vào GuardDog/Semgrep. |
| artifact-lab 02f73e0e 1.0.4 | stealer | downloader_dropper (0,30) | `byted_dast` (sai họ) | Biến thể đổi đích gửi sang Burp Collaborator, khác các bản train; xác suất thấp (0,30) cho thấy mô hình không chắc. |
| ai-labs-snippets-sdk 0.1.0 | other | stealer (0,32) | `ai_labs_pickle` ✓ | Lớp `other` chỉ có 1 mẫu train. Fuzzy vẫn gom đúng họ. |
| lowui 0.0.1 | downloader_dropper | ✓ (0,66) | không khớp | Các mẫu cùng họ khớp được, riêng mẫu này khác mã đủ nhiều. |
| eth-security-auditor, cryptowallet-safety | downloader_dropper | ✓ (0,57; 0,64) | không khớp | Gói chỉ có một `__init__.py` nhỏ, ssdeep/TLSH không đủ dữ liệu để so dù train có 2 mẫu cùng họ. |

## 4. Lưu ý khi báo cáo

- **Fuzzy bị thổi phồng ở 4 họ** `suyo_stealer`, `vtk_osmesa`, `kube_health_tools`, `aiogram_revshell`: train dùng phiên bản khác của *cùng gói* (ssdeep 63–100).
- **Biên an toàn của gói sạch hẹp:** vài gói sạch có xác suất benign dưới 0,5 (netifaces 0,35; ipify 0,44) dù vẫn là lớp cao nhất. Không nên dùng `ml_classify` làm căn cứ duy nhất cho verdict.
- **Eval chỉ còn 1 mẫu reverse_shell** sau hiệu chỉnh nhãn, nên recall theo lớp này không có ý nghĩa thống kê.
- Hai tool là **nguồn phụ** cho phân loại họ (CLAUDE.md mục 4): fuzzy cho biết họ, ML cho biết loại hành vi; kết luận cuối vẫn cần bằng chứng từ GuardDog/Semgrep/đọc mã.
