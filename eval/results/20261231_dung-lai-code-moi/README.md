# Kết quả dựng lại bằng code mới: 200 gói × 3 lần

**Đây là bộ số dùng để báo cáo.** Bảng số tính sẵn ở `reports/SO-LIEU-CUOI.md`.

**Cảnh báo:** có đoạn code và link độc thật, chỉ để đọc. Không để repo thành Public.

## Dựng lại nghĩa là gì

Sau lượt chính thức (`../20261231_chinhthuc-200x3/`), nhóm sửa phần code chạy sau câu trả lời cuối của LLM: lọc IOC, ghép hành vi, ba lỗi trong luật tĩnh, luật YARA. LLM không chạy lại. Code mới đọc lại đúng 3.409 câu trả lời của LLM trong nhật ký cũ rồi viết báo cáo mới.

Làm vậy đúng vì hai điều đã kiểm:

- Code cũ phát lại ra đúng 600/600 báo cáo cũ, không khác chỗ nào.
- Với code mới, toàn bộ 3.409 lời nhắc gửi cho LLM giống hệt từng chữ so với code cũ.

Thời gian, token và RAM trong báo cáo lấy từ lượt chính thức.

## Có gì

- `reports/`: báo cáo cuối của từng lượt. Nhật ký chạy nằm ở `../20261231_chinhthuc-200x3/logs/`.
- `score/`: điểm do `eval.metrics` chấm trên 129 gói có đáp án chi tiết. `claims_review.csv` có nhãn hành vi chấm từng câu.
- `yara/`: 83 luật YARA của code mới. Thiếu luật của 8 gói mà Windows Defender hay bắt nhầm, bản đủ 91 luật ở máy ảo.

Token, webhook của mẫu độc đã thay bằng nhãn `DA_CHE_...`, nên không chấm lại IOC từ thư mục này.
