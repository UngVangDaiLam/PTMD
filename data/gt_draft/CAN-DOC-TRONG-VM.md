# Đáp án 75 gói độc: đã soát đủ

Ngày 31/12/2026 Claude soát lại cả 75 bản nháp bằng đặc trưng trích từ mã thật trong VM: tên hàm, số dòng, chuỗi, địa chỉ và các lớp đã giải mã. Không dùng kết quả của agent để sửa. Nhóm đã đọc và duyệt phần IOC ngày 31/12/2026. Phần hành vi và ATT&CK chưa có người đọc lại.

Cả 75 gói đã ở `data/ground_truth/`. Hai gói vô hại `my-package-jiecub3` và `mecit2` đã được thay bằng `Deeprce 0.0.1` và `dependency-confusion123 1.0.4` (lý do ở `data/BO-MAU.md` mục 6).

## Loại hành vi đã đổi theo mã thật

- `wiki-requests`: reverse_shell sang dependency_confusion_beacon (chỉ gửi thông tin máy).
- `spl-types`, `pystlete`, `pyclack`, `pywhool`, `esqcandyosintcandy`, `esqcandysplitpep`, `mistralai`: stealer sang downloader_dropper (gói chỉ tải mã về chạy, phần trộm dữ liệu không nằm trong gói).
- `just4testlm`: bản nháp đã đổi downloader_dropper sang stealer, soát lại thấy đúng.
- `license-utils-kit`: vừa tải file vừa có sẵn RAT và mã trộm dữ liệu, tạm giữ downloader_dropper.

`data/mo_rong_malicious_list.csv` vẫn ghi loại cũ.

## Phần chưa đọc được

- `lightning`, `embiggen`, `gpsea`: JavaScript bị làm rối, chưa biết nơi nhận dữ liệu.
- `colorinal` (`terminate.so`), `my-fun-tools` (`python313.dll`), file exe trong `aeivasta`, `setnetwork`, `test23414234234`: file nhị phân, chưa dịch ngược.

Giá trị `DA_CHE_...` là token hoặc webhook đã che. **Không push giá trị thật lên GitHub.** Kiểm tiến độ: `python -m scripts.gt_assist check`.
