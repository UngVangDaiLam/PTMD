# Lượt chính thức 31/12/2026: 200 gói × 3 lần

**Cảnh báo:** log chứa đoạn code và link độc thật, chỉ để đọc. Không bấm link, không chép code ra chạy, không để repo thành Public.

Đây là lượt chạy thật có LLM, giữ nguyên bản để làm bằng chứng. Sau lượt này code được sửa thêm, **số để báo cáo nằm ở `../20261231_dung-lai-code-moi/`** và `reports/SO-LIEU-CUOI.md`.

- `logs/`: mỗi lượt một file, mỗi dòng là một bước của agent. Mỗi gói có 3 file ứng với 3 lần chạy.
- `reports/`: báo cáo cuối của từng lượt.
- `score/`: điểm của code lúc chạy, chấm bằng đáp án trước khi bổ sung `bo3to` và `setuptolos`, hành vi chưa chấm. Luật YARA trong `reports/` cũng là bản lúc chạy, trước khi sửa.

Token, webhook của mẫu độc đã thay bằng nhãn `DA_CHE_...`, nên không chấm lại IOC từ thư mục này và luật YARA có nhãn đó cũng không dùng để quét được. Đuôi `_CAT` nghĩa là giá trị gốc bị cắt ngắn trong log.

**Log đã lược mã:** Windows Defender nhận nhầm log của 9 gói là mã độc: pywhool, pyclack, aiohttp-libscss, hyperreq, durabletask, embiggen, gpsea, website-scanner, shenghuo2-getshell. Đoạn mã của mẫu trong đó được thay bằng `[đã lược ...]`, luật YARA của các gói này không để ở đây. Bản đủ nằm trong máy ảo.
