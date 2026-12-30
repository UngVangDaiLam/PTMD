# Kết quả chấm điểm

- Nguồn: `eval/results/20261230_024249_moi-200`
- Model: `qwen2.5:7b` | lớp `<data>`: bật | tag: `moi-200` | số lần chạy: 1 | max_steps: 12
- Commit: `7427432` | chạy trong VM: True | số bản ghi: 200
- Tool không sẵn sàng: không | nhãn chấm tay đã áp: 0

## Verdict

| Phạm vi | Đúng nhãn (chặt) | Phát hiện độc TP/(TP+FN) | Báo nhầm FP/(FP+TN) | Lỗi chạy | Thiếu verdict |
|---|---|---|---|---|---|
| Tất cả | 81.5% (163/200) | 96.0% (96/100) | 19.0% (19/100) | 0 | 0 |
| Lần 1 | 81.5% (163/200) | 96.0% (96/100) | 19.0% (19/100) | 0 | 0 |

146 mẫu chỉ có nhãn độc/sạch (theo thư mục), không tính vào bảng nhận định dưới đây.

## Nhận định (IOC, ATT&CK, hành vi)

| Loại | Đúng | Sai | Bịa | Bỏ sót | Chờ chấm tay | Precision | Recall | F1 | Tỉ lệ bịa | Có dẫn chứng |
|---|---|---|---|---|---|---|---|---|---|---|
| attack (tạm tính) | 60 | 0 | 0 | 28 | 10 | 100.0% (60/60) | 68.2% (60/88) | 81.1% | 0.0% (0/60) | 0.0% (0/70) |
| behavior (tạm tính) | 0 | 0 | 0 | 0 | 79 | N/A (0/0) - chưa đủ dữ liệu | N/A (0/0) - chưa đủ dữ liệu | N/A - chưa đủ dữ liệu | N/A (0/0) - chưa đủ dữ liệu | 98.1% (51/52) |
| ioc | 46 | 4 | 0 | 12 | 0 | 92.0% (46/50) | 79.3% (46/58) | 85.2% | 0.0% (0/50) | 100.0% (50/50) |

Nhận định bị lớp kiểm tra của agent chặn (chuyển sang unknowns, không chấm): 6

"Tạm tính": còn dòng chờ chấm tay trong `claims_review.csv`; chưa dùng làm số liệu chính thức.

## Ổn định qua các lần chạy

- Không áp dụng (chỉ 1 lần chạy hoặc baseline)

## Hiệu quả (trung bình mỗi lần chạy thành công)

| Chỉ số | Trung bình | Số bản ghi có dữ liệu |
|---|---|---|
| steps | 5.6 | 200 |
| tool_calls | 4.89 | 200 |
| tool_errors | 0.06 | 200 |
| format_errors | 0.04 | 200 |
| tokens | 16152.21 | 200 |
| seconds | 141.73 | 200 |
| ram_peak_mb | 423.54 | 200 |
| llm_ram_mb | 5217.1 | 200 |
| llm_vram_mb | 0.0 | 200 |

## YARA

- Báo cáo có luật đã kiểm tra: 86; đạt TPR ≥ 90% và FPR = 0: 13
- TPR trung bình: 0.2 (n=86); FPR trung bình: 0.0 (n=86)
- TPR trung bình không tính mẫu nguồn: 0.15 (n=82)
- Luật chỉnh trên bộ tách riêng (data/train): 86/86
- Lưu ý: TPR/FPR do yara_generate_test đo trên data/malicious (có cả mẫu nguồn) và data/benign. Luật chỉnh riêng trên data/train thì đây là số trên bộ tách riêng; các luật còn lại được chỉnh trên chính bộ này nên số lạc quan

| Luật | TPR | TPR không tính mẫu nguồn | FPR |
|---|---|---|---|
| IOC + mã (luật trong báo cáo) | 0.23 (n=68) | 0.18 (n=65) | 0.0 (n=68) |
| Chỉ IOC (để so sánh) | 0.2 (n=68) | 0.15 (n=65) | 0.0 (n=68) |

## Vấn đề dữ liệu

- 146 mẫu không có đáp án chi tiết, chỉ chấm verdict theo thư mục: aws-requests-auth-0.4.3, awscli_login-1.0, base58-2.2.0, bit-0.8.0, cloudpickle-3.1.3 ...
