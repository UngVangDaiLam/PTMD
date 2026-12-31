# Việc còn lại với đáp án 75 gói độc

75 file trong `data/gt_draft/` là **bản nháp do Claude soạn ngày 31/12** từ các đoạn mã có trong nhật ký lần chạy 200 gói. Claude không mở file mẫu. Vì đoạn mã do chính agent chọn nên chỗ agent bỏ qua thì bản nháp cũng có thể thiếu: **phải có người đọc lại mã gốc trong VM**, nếu không thì điểm "bỏ sót" sẽ đẹp giả.

- **A (40 gói):** đủ mã để viết, chỉ cần soát.
- **B (25 gói):** thiếu một phần, đọc đúng chỗ ghi ở cột cuối.
- **C (10 gói):** chưa thấy payload hoặc nghi mẫu không còn độc, làm trước.

Cách làm từng gói trong VM:

```
export CMP198_SANDBOX=1
python -m scripts.gt_assist show <mẫu>                                   # liệt kê file
python -m scripts.gt_assist show <mẫu> setup.py --start 1 --count 80     # đọc mã, không chạy
```

Soát xong thì sửa file nháp, xoá dòng `"draft": true`, chuyển sang `data/ground_truth/`, rồi chạy `python -m scripts.gt_assist check`. Không chép đáp án theo báo cáo của agent. Giải mã thì chỉ đọc kết quả, không `exec`.

Giá trị `DA_CHE_...` là token hoặc webhook đã che. Nó khớp với kết quả đã che trong repo; chấm trên kết quả gốc trong VM thì phải thay bằng giá trị thật, và **không push giá trị thật lên GitHub**.

| # | Mẫu | Mức | Cần làm trong VM |
|---|---|---|---|
| 9 | 2026-04-21-my-package-jiecub3-v1.6.0 | C | Dòng 11 my_package/__init__.py có lệnh reverse shell tới 121.40.190.95:54325 nhưng ĐÃ BỊ COMMENT, không chạy. Quét setup.py không thấy gì. Kiểm setup.py và mọi file .py: nếu không có chỗ nào chạy thì phiên bản này vô hại, nhóm quyết giữ nhãn độc hay thay mẫu |
| 15 | 2025-06-06-my-fun-tools-v0.1.2 | C | Chỉ biết setup.py có cmdclass + exec và gói kèm configs/python313.dll (tên file, chưa có số dòng). Đọc setup.py để ghi hành vi, dòng, ATT&CK (dự kiến T1059.006, T1027, T1574) |
| 19 | 2024-07-09-pystlete-v2.9 | C | Payload Fernet chưa giải: giải trong VM (chỉ đọc) để lấy IOC và hành vi đánh cắp cụ thể |
| 24 | 2025-07-04-hellotesthim-v0.1.1 | C | Sau 64 lớp vẫn còn một lớp exec XOR + zlib: giải tiếp trong VM để lấy IOC và xác nhận trộm dữ liệu Chrome (T1555.003) |
| 25 | 2025-07-04-pypiion-v0.1.1 | C | Sau 64 lớp vẫn còn một lớp exec XOR + zlib: giải tiếp trong VM để lấy IOC và xác nhận trộm dữ liệu Chrome (T1555.003) |
| 34 | 2024-07-03-spl-types-v1.0.7 | C | Payload cp1026 bị cắt trong nhật ký: giải trong VM (chỉ đọc) để lấy IOC và hành vi trộm ví |
| 36 | 2023-05-27-pyclack-v1.0.0 | C | Payload XOR bị cắt trong nhật ký: giải trong VM (chỉ đọc) để lấy IOC, xác nhận steganography (T1027.003) và gửi thông tin máy |
| 37 | 2023-05-17-pywhool-v1.0.0 | C | Payload XOR bị cắt trong nhật ký: giải trong VM (chỉ đọc) để lấy IOC, xác nhận steganography (T1027.003) và gửi thông tin máy |
| 69 | 2024-09-15-mecit2-v1.0.0 | C | Chuỗi là chữ giữ chỗ "CODE_REPLACE" chưa thay payload nên lệnh không làm gì; không thấy gửi thông tin máy như OSV ghi. Nhóm quyết giữ nhãn độc hay thay mẫu |
| 72 | 2023-03-20-pydefender-v1.0.3 | C | OSV nói setup.py ghi đè install, tải và chạy script batch, nhưng nhật ký chưa thấy cmdclass: giải mã __main__.py và đọc pydefender/__init__.py trong VM |
| 6 | 2025-03-09-wiki-requests-v0.0.3 | B | OSV nói có mở reverse shell nhưng đoạn đã xem chỉ có gửi thông tin máy: đọc nốt setup.py từ dòng 56 |
| 10 | 2025-11-23-hooktest1-v0.1.1 | B | Giải TOKEN ở src/hooktest1/main.py:538 trong VM rồi thêm IOC token; xác nhận phần nhận lệnh Discord (T1102) và chạy lệnh (T1059) |
| 11 | 2025-12-02-hooktest3-v0.1.1 | B | Giải TOKEN ở src/hooktest3/main.py:941 trong VM rồi thêm IOC token; xác nhận phần nhận lệnh Discord (T1102) và chạy lệnh (T1059) |
| 12 | 2026-03-21-aiolrucache-v0.3.0 | B | Chụp màn hình, đọc clipboard (T1113, T1115) theo OSV, nằm trong bytecode nên chưa xác nhận |
| 13 | 2025-07-22-colorinal-v0.1.7 | B | Mã độc nằm trong terminate.so, không đọc được bằng phân tích mã Python; kiểm thêm bản DLL cho Windows |
| 16 | 2023-04-20-aeivasta-v0.3 | B | Phần cuối payload Linux và lệnh chạy file exe bị cắt trong nhật ký, giải lại dòng 28 và 30 để xác nhận |
| 17 | 2023-04-27-setnetwork-v0.2 | B | Phần cuối payload Linux và lệnh chạy file exe bị cắt trong nhật ký, giải lại dòng 28 và 30 để xác nhận |
| 18 | 2023-04-14-test23414234234-v0.6 | B | Phần cuối payload Linux và lệnh chạy file exe bị cắt trong nhật ký, giải lại dòng 28 và 30 để xác nhận |
| 20 | 2024-09-07-hyperreq-v0.1 | B | Danh sách dữ liệu bị trộm suy từ IOC và import, giải lại dòng 3 để ghi đủ |
| 23 | 2023-03-18-robloxapiaccess-v0.0.2 | B | Mã nằm trong hàm robloxmessage, chỉ chạy khi được gọi |
| 26 | 2025-04-23-s3transfer-sl-v0.12.5 | B | Đọc dòng 28-50 để xác nhận luồng lấy token Azure |
| 31 | 2025-12-03-hellospa-v90.0.0 | B | Kiểm mã chạy lúc nào: chưa thấy chỗ gọi main() |
| 38 | 2023-03-03-esqcandyosintcandy-v1.61 | B | Lệnh PowerShell bị cắt sau -OutFile: giải base64 dòng 9 trong VM để lấy đủ URL, đường dẫn lưu và lệnh chạy file |
| 39 | 2023-02-27-esqcandysplitpep-v8.82 | B | URL cdn.discordapp.com/attachments/1031686717423501312/... bị cắt: giải base64 dòng 9 trong VM để lấy đủ URL, đường dẫn lưu và lệnh chạy file |
| 40 | 2026-04-24-elementary-data-v0.23.3 | B | Lớp trong cùng bị cắt: giải tiếp trong VM để lấy IOC và xác nhận gom credential, ví, token cloud (T1552.001, T1041) |
| 42 | 2026-04-30-lightning-v2.6.3 | B | router_runtime.js nặng 11 MB, chưa đọc: tìm địa chỉ nhận dữ liệu trong VM |
| 43 | 2026-06-08-embiggen-v0.11.97 | B | Việc tải Bun suy từ OSV và phần đầu file .pth, đọc đủ dòng 1 để xác nhận; địa chỉ nhận dữ liệu nằm trong _index.js, chưa đọc |
| 44 | 2026-06-08-gpsea-v0.9.14 | B | Việc tải Bun suy từ OSV và phần đầu file .pth, đọc đủ dòng 1 để xác nhận; địa chỉ nhận dữ liệu nằm trong _index.js, chưa đọc |
| 52 | 2026-03-23-license-utils-kit-v0.1rc3 | B | Địa chỉ máy chủ C2 và token Telegram nằm trong payload đã giải (124 KB), đọc trong VM để thêm IOC; Loại hành vi: downloader hay RAT/stealer, nhóm chốt |
| 59 | 2025-06-09-chimera-sandbox-extensions-v0.1.42 | B | Tên miền gốc (biến domain, host) nằm trước dòng 66: đọc trong VM để thêm IOC và T1568.002 |
| 64 | 2024-11-17-instacart-roulette-daemon-client-v10.0.999 | B | Tên miền ghép từ get_daemon() trước dòng 33: đọc và giải base64 trong VM để thêm IOC |
| 67 | 2024-09-19-pdf2doc-v0.3.9 | B | Chỗ gửi dữ liệu nằm sau dòng 57: đọc setup.py dòng 50-175 để lấy địa chỉ nhận, thêm IOC và T1041 hoặc T1048.003 |
| 71 | 2026-04-17-aet-test-v1.0.1 | B | Hook egg_info ở setup.py:31 chưa xem nội dung: xác nhận có gọi gửi tin khi cài (T1059.006) |
| 74 | 2024-06-17-importlib-metadate-v99.99 | B | Lệnh curl bị cắt trong nhật ký: đọc đủ dòng 14 để kiểm URL và danh sách dữ liệu |
| 75 | 2024-06-17-nt4padyp3-v0.0.2 | B | Lệnh curl bị cắt trong nhật ký: đọc đủ dòng 14 để kiểm URL và danh sách dữ liệu |
| 1 | 2023-05-15-boogipoper-v0.1.0 | A | Soát lại dòng dẫn chứng |
| 2 | 2023-05-15-shellapp-v0.1.0 | A | Soát lại dòng dẫn chứng |
| 3 | 2023-05-15-xxxsss-v0.1.0 | A | Soát lại dòng dẫn chứng |
| 4 | 2023-05-16-zwhrce-v0.0.1 | A | Soát lại dòng dẫn chứng |
| 5 | 2023-05-14-shenghuo2-getshell-v0.0.1 | A | Soát lại dòng dẫn chứng |
| 7 | 2026-02-28-jwrincident-v1.0.1 | A | Soát lại dòng dẫn chứng |
| 8 | 2023-05-18-qyrm-pipinject4-v1.0 | A | Soát lại dòng dẫn chứng |
| 14 | 2024-10-30-hmac2-v0.0.2 | A | Phần chạy lệnh nhận từ máy chủ bị cắt trong nhật ký, giải chuỗi dòng 11 để xác nhận và lấy số cổng |
| 21 | 2024-10-01-website-scanner-v1.0.0 | A | Soát lại dòng dẫn chứng |
| 22 | 2024-06-06-requestn-v8.0 | A | Soát lại dòng dẫn chứng |
| 27 | 2025-01-19-mlc-ai-nightly-cu123-v9.9.9 | A | Soát lại dòng dẫn chứng |
| 28 | 2025-01-19-mlc-llm-nightly-cu123-v9.9.9 | A | Soát lại dòng dẫn chứng |
| 29 | 2025-05-06-veriftest1asdl-v1 | A | Soát lại dòng dẫn chứng |
| 30 | 2024-10-22-gal32fjdsbf89hnd-v1 | A | Soát lại dòng dẫn chứng |
| 32 | 2026-04-01-eht-account-v0.13.7 | A | Soát lại dòng dẫn chứng |
| 33 | 2026-04-01-ether-account-v0.13.7 | A | Soát lại dòng dẫn chứng |
| 35 | 2024-12-31-requetses-v0.5 | A | Chỉ chạy khi có nơi gọi send_documents |
| 41 | 2026-05-12-mistralai-v2.4.6 | A | Soát lại dòng dẫn chứng |
| 45 | 2024-08-17-juphelp-v0.1.0 | A | Kiểm mã chạy lúc nào: updateData chưa thấy chỗ gọi |
| 46 | 2024-11-12-backwwi-v0.1.0 | A | Soát lại dòng dẫn chứng |
| 47 | 2025-02-18-singtok-v0.0.4 | A | Soát lại dòng dẫn chứng |
| 48 | 2025-02-18-tiksing-v0.0.2 | A | Soát lại dòng dẫn chứng |
| 49 | 2025-05-15-myownpyfiglet-v0.0.1 | A | Soát lại dòng dẫn chứng |
| 50 | 2025-05-15-rich-figlet-v0.0.2 | A | Soát lại dòng dẫn chứng |
| 51 | 2026-03-26-fluxhttp-v1.0.2 | A | Chỉ chạy khi có nơi gọi check_feature |
| 53 | 2026-04-07-databaselooks-v0.0.4 | A | Soát lại dòng dẫn chứng |
| 54 | 2026-04-12-bloxy-api-v3.4.0 | A | Soát lại dòng dẫn chứng |
| 55 | 2026-03-24-roboat-util-v2.40 | A | Soát lại dòng dẫn chứng |
| 56 | 2026-03-21-thisismytest-v5.0.0 | A | Soát lại dòng dẫn chứng |
| 57 | 2026-03-29-safecheckit-v2.0.0 | A | Soát lại dòng dẫn chứng |
| 58 | 2026-04-09-just4testlm-v0.9.0 | A | Danh sách ghi downloader_dropper nhưng mã chỉ gửi biến môi trường, đã đổi thành stealer: nhóm xác nhận |
| 60 | 2026-05-19-durabletask-v1.4.3 | A | Soát lại dòng dẫn chứng |
| 61 | 2024-08-24-anaconda-anon-usage-v0.4.9 | A | Soát lại dòng dẫn chứng |
| 62 | 2024-08-10-aiohttp-libscss-v0.25.0 | A | Soát lại dòng dẫn chứng |
| 63 | 2024-11-29-byted-df-v99.1.1 | A | Soát lại dòng dẫn chứng |
| 65 | 2025-02-05-lightgboost-v1.1.4 | A | Soát lại dòng dẫn chứng |
| 66 | 2025-06-07-atlasctf-21-prod-00-v99.99.99 | A | OSV nói gửi /etc/passwd nhưng mã đọc /flag.txt (kiểu bài CTF) |
| 68 | 2024-09-20-asciidrawing-v0.1.2 | A | Soát lại dòng dẫn chứng |
| 70 | 2026-04-15-neverinstallme-v0.1.7 | A | Soát lại dòng dẫn chứng |
| 73 | 2023-03-20-reuquests-v2.28.2 | A | Đọc dòng 204-225 để ghi nốt các file bị gom |
