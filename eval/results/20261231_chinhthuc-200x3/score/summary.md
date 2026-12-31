# Kết quả chấm điểm

- Nguồn: `/home/kali/kq-chinhthuc/20261230_231702_200x3`
- Model: `qwen2.5:7b-gpu` | lớp `<data>`: bật | tag: `200x3` | số lần chạy: 3 | max_steps: 12
- Commit: `None` | chạy trong VM: True | số bản ghi: 600
- Tool không sẵn sàng: không | nhãn chấm tay đã áp: 0

## Verdict

| Phạm vi | Đúng nhãn (chặt) | Phát hiện độc TP/(TP+FN) | Báo nhầm FP/(FP+TN) | Lỗi chạy | Thiếu verdict |
|---|---|---|---|---|---|
| Tất cả | 91.0% (546/600) | 95.0% (285/300) | 8.0% (24/300) | 0 | 3 |
| Lần 1 | 91.0% (182/200) | 95.0% (95/100) | 8.0% (8/100) | 0 | 1 |
| Lần 2 | 91.0% (182/200) | 95.0% (95/100) | 8.0% (8/100) | 0 | 1 |
| Lần 3 | 91.0% (182/200) | 95.0% (95/100) | 8.0% (8/100) | 0 | 1 |

71 mẫu chỉ có nhãn độc/sạch (theo thư mục), không tính vào bảng nhận định dưới đây.

## Nhận định (IOC, ATT&CK, hành vi)

| Loại | Đúng | Sai | Bịa | Bỏ sót | Chờ chấm tay | Precision | Recall | F1 | Tỉ lệ bịa | Có dẫn chứng |
|---|---|---|---|---|---|---|---|---|---|---|
| attack (tạm tính) | 1173 | 0 | 0 | 222 | 231 | 100.0% (1173/1173) | 84.1% (1173/1395) | 91.4% | 0.0% (0/1173) | 88.7% (1245/1404) |
| behavior (tạm tính) | 0 | 0 | 0 | 0 | 1062 | N/A (0/0) - chưa đủ dữ liệu | N/A (0/0) - chưa đủ dữ liệu | N/A - chưa đủ dữ liệu | N/A (0/0) - chưa đủ dữ liệu | 86.4% (500/579) |
| ioc | 609 | 138 | 0 | 72 | 0 | 81.5% (609/747) | 89.4% (609/681) | 85.3% | 0.0% (0/747) | 92.4% (690/747) |

Nhận định bị lớp kiểm tra của agent chặn (chuyển sang unknowns, không chấm): 27

"Tạm tính": còn dòng chờ chấm tay trong `claims_review.csv`; chưa dùng làm số liệu chính thức.

## Ổn định qua các lần chạy

- Nhận định giống nhau ở cả 3 lần / tổng nhận định: 98.9% (1032/1043) trên 200 mẫu
- Mẫu bị bỏ vì thiếu lần chạy hợp lệ: 0
- Cách đếm: so verdict, loại hành vi, IOC, ATT&CK đã chuẩn hoá; mô tả hành vi (câu tự do) không tính

| Mẫu | Ổn định | Nhận định không lặp lại đủ |
|---|---|---|
| benign/delegator.py-0.1.1 | 20.0% (1/5) | attack:T1195.002, behavior_type:downloader_dropper, verdict:malicious, verdict:suspicious |
| malicious/2026-04-01-kube-health-tools-v1.0.0 | 75.0% (6/8) | behavior_type:downloader_dropper, behavior_type:stealer |
| malicious/2023-04-20-aeivasta-v0.3 | 84.6% (11/13) | behavior_type:downloader_dropper, behavior_type:reverse_shell |
| malicious/2023-04-27-setnetwork-v0.2 | 86.7% (13/15) | behavior_type:downloader_dropper, behavior_type:other |
| malicious/2026-03-23-license-utils-kit-v0.1rc3 | 95.5% (21/22) | behavior_type:stealer |

## Hiệu quả (trung bình mỗi lần chạy thành công)

| Chỉ số | Trung bình | Số bản ghi có dữ liệu |
|---|---|---|
| steps | 5.61 | 600 |
| tool_calls | 6.04 | 600 |
| tool_errors | 0.1 | 600 |
| format_errors | 0.05 | 600 |
| tokens | 16600.75 | 600 |
| seconds | 25.72 | 600 |
| ram_peak_mb | 455.42 | 600 |
| llm_ram_mb | 0.0 | 599 |
| llm_vram_mb | 4541.3 | 599 |

## YARA

- Báo cáo có luật đã kiểm tra: 290; đạt TPR ≥ 90% và FPR = 0: 42
- TPR trung bình: 0.2 (n=290); FPR trung bình: 0.0 (n=290)
- TPR trung bình không tính mẫu nguồn: 0.15 (n=278)
- Luật chỉnh trên bộ tách riêng (data/train): 290/290
- Lưu ý: TPR/FPR do yara_generate_test đo trên data/malicious (có cả mẫu nguồn) và data/benign. Luật chỉnh riêng trên data/train thì đây là số trên bộ tách riêng; các luật còn lại được chỉnh trên chính bộ này nên số lạc quan

| Luật | TPR | TPR không tính mẫu nguồn | FPR |
|---|---|---|---|
| IOC + mã (luật trong báo cáo) | 0.22 (n=243) | 0.17 (n=231) | 0.0 (n=243) |
| Chỉ IOC (để so sánh) | 0.2 (n=243) | 0.14 (n=231) | 0.0 (n=243) |

## Vấn đề dữ liệu

- 71 mẫu không có đáp án chi tiết, chỉ chấm verdict theo thư mục: aws-requests-auth-0.4.3, awscli_login-1.0, base58-2.2.0, bit-0.8.0, cloudpickle-3.1.3 ...
