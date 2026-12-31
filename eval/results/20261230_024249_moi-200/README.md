# Lượt chạy 200 mẫu, 30/12/2026

**Cảnh báo:** log chứa đoạn code và link độc thật, chỉ để đọc. Không bấm link, không chép code ra chạy, không để repo thành Public.

- `bang-cong-cu.xlsx`: mỗi gói một dòng. Xem file này trước để chọn gói cần đọc.
- `SO-SANH.md`: kết quả code gốc và code đã sửa.
- `logs/`: mỗi gói một file, mỗi dòng là một bước của agent.
- `reports/`: báo cáo cuối của từng gói.
- `score/`: điểm chấm và các dòng chờ chấm.

Token, webhook của mẫu độc đã thay bằng nhãn `DA_CHE_...`; cùng một nhãn là cùng một giá trị gốc. Log chưa che được giữ ngoài repo.

**Log đã lược mã:** 9 gói sau bị Windows Defender nhận nhầm log là mã độc và xoá mất: pywhool, pyclack, aiohttp-libscss, hyperreq, durabletask, embiggen, gpsea, website-scanner, shenghuo2-getshell. Trong `logs/` và `reports/` của 9 gói này, đoạn mã của mẫu được thay bằng dòng `[đã lược ...]`. Suy nghĩ của agent, tên công cụ, tên rule, file, số dòng và kết luận giữ nguyên. Bản đủ nằm trong máy ảo và máy của Hiệp. Không chấm điểm lại từ thư mục này, điểm trong `score/` tính từ bản đủ.
