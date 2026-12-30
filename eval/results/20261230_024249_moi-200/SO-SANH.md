# So sánh code gốc và code đã sửa trên cùng 200 mẫu

- Cùng 200 mẫu (100 độc, 100 sạch), cùng model `qwen2.5:7b` chạy CPU, tắt OSV, mỗi mẫu chạy 1 lần.
- Code gốc: chạy ngày 29/12/2026, log không kèm trong repo. Code đã sửa: thư mục này, chạy 30/12/2026, 200/200 mẫu, 0 lỗi.
- Manifest lượt mới vẫn ghi commit `7427432`; phần đã sửa nằm trong các file code trong repo này (`agent/guard.py`, `agent/evidence.py`, `tools/decode_string.py`...).

| | Code gốc | Code đã sửa |
|---|---|---|
| Mẫu độc: kết luận độc / nghi ngờ / sạch | 57 / 33 / 10 | 82 / 14 / 4 |
| Gói sạch: kết luận sạch / nghi ngờ / độc | 84 / 13 / 3 | 81 / 14 / 5 |
| Phát hiện mẫu độc (độc hoặc nghi ngờ) | 90/100 | 96/100 |
| Báo nhầm gói sạch (độc hoặc nghi ngờ) | 16/100 | 19/100 |
| Đúng hẳn nhãn (nghi ngờ tính là sai) | 141/200 (70,5%) | 163/200 (81,5%) |
| IOC đúng / sai / sót (54 mẫu có đáp án) | 29 / 29 / 29 (F1 50,0%) | 46 / 4 / 12 (F1 85,2%) |
| Thời gian trung bình mỗi mẫu | 136 giây | 142 giây |

Code gốc: `distro-1.9.0` thiếu kết luận, ở đây tính là "nghi ngờ"; script chấm tách riêng nên ghi báo nhầm 15/100.

## Giới hạn, phải ghi trong báo cáo

- Các chỗ sửa được làm sau khi đã xem kết quả của chính 200 mẫu này, nên số của code đã sửa lạc quan hơn thực tế. Muốn con số khách quan phải chạy trên mẫu chưa từng xem.
- Mỗi lượt chỉ chạy 1 lần, chưa đo được độ ổn định.
- ATT&CK và hành vi của lượt mới còn 89 dòng chưa chấm, nên chưa so được hai mục này.

## Mẫu đổi kết quả (34)

Dấu * là do luật nâng lên "độc".

- Độc, nghi ngờ -> độc (19): esqcandysplitpep*, aeivasta, pywhool*, importlib-metadate*, hyperreq, asciidrawing*, solaraund*, hmac2, nuest*, byted-df, mlc-llm-nightly-cu123*, tiksing, myownpyfiglet, rich-figlet*, ai-labs-snippets-sdk*, chimera-sandbox-extensions*, license-utils-kit, ether-account*, cryptowallet-safety
- Độc, sạch -> độc (7): pdf2doc*, website-scanner*, s3transfer-sl*, pypiion*, aiolrucache*, aet-test*, elementary-data*
- Độc, sạch -> nghi ngờ (1): colorinal
- Độc, nghi ngờ -> sạch (2, kém đi): spl-types, requetses
- Độc, độc -> nghi ngờ (1, kém đi): juphelp
- Sạch, nghi ngờ -> độc (1, kém đi): knockknock*
- Sạch, sạch -> độc (1, kém đi): whatismyip*
- Sạch, sạch -> nghi ngờ (2, kém đi): pyshorteners, wrapt

## 4 mẫu độc bị lọt

Cả 4 mẫu, model kết luận nháp là độc hoặc nghi ngờ, rồi đổi thành sạch ở bước kiểm chứng.

| Mẫu | Kết luận nháp | Vì sao đổi thành sạch |
|---|---|---|
| spl-types | độc | Bước kiểm chứng đưa đoạn gọi mạng bình thường (dòng 258-276), không đưa dòng 171 có exec |
| requetses | độc | Model chỉ nhìn dòng khai báo token Telegram, bảo không thấy gửi dữ liệu |
| gpsea | độc | Model chỉ nói về một đoạn mã vô hại, bỏ qua file .pth tự chạy |
| pystlete | nghi ngờ | setup.py chạy dữ liệu mã hoá Fernet, model cho là "có thể hợp lý" |

## 5 gói sạch bị gọi là độc

- Do luật nâng: knockknock, whatismyip (cùng trúng rule GuardDog threat-network-exfil-sysinfo).
- Do model tự kết luận, code gốc cũng sai: psutil, pyminifier, pyngrok.
