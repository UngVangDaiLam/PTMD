# Kết quả chấm điểm

- Nguồn: `/home/kali/phat/moi`
- Model: `qwen2.5:7b-gpu` | lớp `<data>`: bật | tag: `dung-lai-code-moi` | số lần chạy: 3 | max_steps: 12
- Commit: `None` | chạy trong VM: True | số bản ghi: 600
- Tool không sẵn sàng: không | nhãn chấm tay đã áp: 1150

## Verdict

| Phạm vi | Đúng nhãn (chặt) | Phát hiện độc TP/(TP+FN) | Báo nhầm FP/(FP+TN) | Lỗi chạy | Thiếu verdict |
|---|---|---|---|---|---|
| Tất cả | 91.5% (549/600) | 95.0% (285/300) | 7.0% (21/300) | 0 | 3 |
| Lần 1 | 91.5% (183/200) | 95.0% (95/100) | 7.0% (7/100) | 0 | 1 |
| Lần 2 | 91.5% (183/200) | 95.0% (95/100) | 7.0% (7/100) | 0 | 1 |
| Lần 3 | 91.5% (183/200) | 95.0% (95/100) | 7.0% (7/100) | 0 | 1 |

71 mẫu chỉ có nhãn độc/sạch (theo thư mục), không tính vào bảng nhận định dưới đây.

## Nhận định (IOC, ATT&CK, hành vi)

| Loại | Đúng | Sai | Bịa | Bỏ sót | Chờ chấm tay | Precision | Recall | F1 | Tỉ lệ bịa | Có dẫn chứng |
|---|---|---|---|---|---|---|---|---|---|---|
| attack (tạm tính) | 1191 | 0 | 0 | 228 | 195 | 100.0% (1191/1191) | 83.9% (1191/1419) | 91.3% | 0.0% (0/1191) | 88.5% (1227/1386) |
| behavior | 360 | 46 | 0 | 93 | 0 | 88.7% (360/406) | 79.5% (360/453) | 83.8% | 0.0% (0/406) | 96.8% (393/406) |
| ioc | 612 | 90 | 0 | 81 | 0 | 87.2% (612/702) | 88.3% (612/693) | 87.7% | 0.0% (0/702) | 94.0% (660/702) |

Nhận định bị lớp kiểm tra của agent chặn (chuyển sang unknowns, không chấm): 27

"Tạm tính": còn dòng chờ chấm tay trong `claims_review.csv`; chưa dùng làm số liệu chính thức.

## Ổn định qua các lần chạy

- Nhận định giống nhau ở cả 3 lần / tổng nhận định: 98.9% (1001/1012) trên 200 mẫu
- Mẫu bị bỏ vì thiếu lần chạy hợp lệ: 0
- Cách đếm: so verdict, loại hành vi, IOC, ATT&CK đã chuẩn hoá; mô tả hành vi (câu tự do) không tính

| Mẫu | Ổn định | Nhận định không lặp lại đủ |
|---|---|---|
| benign/delegator.py-0.1.1 | 20.0% (1/5) | attack:T1195.002, behavior_type:downloader_dropper, verdict:malicious, verdict:suspicious |
| malicious/2026-04-01-kube-health-tools-v1.0.0 | 75.0% (6/8) | behavior_type:downloader_dropper, behavior_type:stealer |
| malicious/2023-04-20-aeivasta-v0.3 | 84.6% (11/13) | behavior_type:downloader_dropper, behavior_type:reverse_shell |
| malicious/2023-04-27-setnetwork-v0.2 | 84.6% (11/13) | behavior_type:downloader_dropper, behavior_type:other |
| malicious/2026-03-23-license-utils-kit-v0.1rc3 | 95.0% (19/20) | behavior_type:stealer |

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

- Báo cáo có luật đã kiểm tra: 287; đạt TPR ≥ 90% và FPR = 0: 42
- TPR trung bình: 0.2 (n=287); FPR trung bình: 0.0 (n=287)
- TPR trung bình không tính mẫu nguồn: 0.15 (n=275)
- Luật chỉnh trên bộ tách riêng (data/train): 287/287
- Lưu ý: TPR/FPR do yara_generate_test đo trên data/malicious (có cả mẫu nguồn) và data/benign. Luật chỉnh riêng trên data/train thì đây là số trên bộ tách riêng; các luật còn lại được chỉnh trên chính bộ này nên số lạc quan

| Luật | TPR | TPR không tính mẫu nguồn | FPR |
|---|---|---|---|
| IOC + mã (luật trong báo cáo) | 0.22 (n=234) | 0.17 (n=222) | 0.0 (n=234) |
| Chỉ IOC (để so sánh) | 0.21 (n=234) | 0.15 (n=222) | 0.0 (n=234) |

## Vấn đề dữ liệu

- 71 mẫu không có đáp án chi tiết, chỉ chấm verdict theo thư mục: aws-requests-auth-0.4.3, awscli_login-1.0, base58-2.2.0, bit-0.8.0, cloudpickle-3.1.3 ...
