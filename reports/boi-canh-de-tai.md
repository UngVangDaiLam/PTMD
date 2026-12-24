# Bối cảnh đề tài: vì sao cần agent phân tích gói PyPI độc hại

Soạn 24/12/2026 (AI hỗ trợ soạn, nhóm đọc lại trước khi đưa vào báo cáo).

## 1. Vấn đề

PyPI là kho gói chính thức của Python. Lập trình viên lấy thư viện về bằng một lệnh `pip install <tên gói>`, thường không đọc mã bên trong.

Với gói dạng mã nguồn (sdist), pip phải chạy bước build, nên mã trong `setup.py` có thể **chạy ngay lúc cài**. Với gói đã build sẵn (wheel), mã độc thường chạy khi nạn nhân `import` gói. Cả hai trường hợp nạn nhân đều không cần mở file lạ nào như với `.exe`.

Kẻ tấn công thường đưa mã độc tới nạn nhân bằng ba cách:

| Cách | Diễn ra thế nào |
|---|---|
| Typosquatting | Đăng gói có tên gần giống gói nổi tiếng, chờ người dùng gõ nhầm |
| Dependency confusion | Đăng gói công khai trùng tên gói nội bộ của công ty, công cụ build lấy nhầm |
| Chiếm gói thật | Chiếm tài khoản hoặc quy trình phát hành, chèn mã độc vào bản chính thức |

Đây là tấn công chuỗi cung ứng phần mềm, mã MITRE ATT&CK T1195.002.

## 2. Hai vụ việc tiêu biểu

### Tháng 3/2024: hàng trăm gói nhái tên

- Check Point phát hiện **hơn 500 gói độc**, đăng thành hai đợt (khoảng 200 rồi hơn 300 gói). Mỗi gói dùng một tài khoản riêng nên khó lần ra nhau [1].
- Mã độc nằm trong `setup.py`, tức là chạy lúc cài. Nó tải mã giai đoạn hai về để lấy mật khẩu, file cá nhân và dữ liệu ví tiền ảo [1].
- PyPI phải **tạm ngừng đăng ký tài khoản và tạo dự án mới khoảng 10 giờ** ngày 28/3/2024 [2][3].

### Tháng 12/2024: thư viện AI Ultralytics bị chèn mã đào tiền ảo

- Bốn phiên bản chính thức bị nhiễm: 8.3.41, 8.3.42, 8.3.45, 8.3.46 [4][5]. Thư viện này có gần 60 triệu lượt tải [4].
- Kẻ tấn công không phá PyPI mà lợi dụng lỗi trong quy trình build trên GitHub Actions. Đợt hai dùng một API token PyPI chưa bị thu hồi [5].
- Mã độc tải về XMRig, phần mềm đào tiền ảo [4]. Bản 8.3.42 định dùng để vá lỗi vẫn còn mã độc [4].

**Rút ra:** kiểm tra tên gói thôi thì không đủ, vì gói thật và nổi tiếng vẫn có thể bị nhiễm. Phải xem mã bên trong từng phiên bản.

## 3. Cách làm hiện có và chỗ còn thiếu

| Cách làm | Làm được gì | Còn thiếu |
|---|---|---|
| Đọc mã bằng tay | Hiểu đúng hành vi | Chậm, không theo kịp hàng trăm gói đăng cùng lúc |
| Quét theo rule (GuardDog, Semgrep) | Nhanh, chỉ ra file và dòng đáng ngờ | Không hiểu ngữ cảnh nên có thể báo nhầm gói sạch; người dùng vẫn phải tự tổng hợp |
| Tra danh sách (OSV, VirusTotal) | Nhận ra gói đã bị báo cáo | Gói mới thì chưa có dữ liệu |
| Hỏi thẳng LLM | Đọc và diễn giải được mã | Có thể bịa; gửi mẫu lên đám mây thì vi phạm yêu cầu của môn học |

## 4. Đề tài của nhóm

Nhóm xây dựng một agent kết hợp các cách trên:

- **Đọc thông tin gói trước, rồi mới chọn công cụ** phù hợp với dấu hiệu thấy được, thay vì chạy hết mọi công cụ.
- **Công cụ đưa bằng chứng, mô hình ngôn ngữ tổng hợp.** Nhận định không gắn được với công cụ nào đã chạy thì bị loại khỏi báo cáo.
- **Kết quả dùng được ngay:** kết luận, hành vi, IOC, mã ATT&CK và luật YARA để tìm các gói tương tự.
- **An toàn:** mô hình nhỏ (Qwen2.5-7B) chạy tại chỗ trong máy ảo cô lập, chỉ đọc mã dạng văn bản, không cài hay chạy gói.

**Giới hạn:** agent hỗ trợ người phân tích, không thay thế họ. Mô hình nhỏ vẫn có thể diễn giải sai, và hiệu quả của luồng mới còn đang được đo.

## 5. Bản nói ngắn (khoảng 45 giây)

> "Lập trình viên Python cài thư viện bằng một lệnh `pip install`, và mã trong gói có thể chạy ngay lúc cài. Kẻ tấn công lợi dụng điều này bằng cách đăng gói nhái tên, hoặc chiếm luôn gói thật.
>
> Tháng 3/2024, Check Point phát hiện hơn 500 gói nhái tên đánh cắp dữ liệu, PyPI phải tạm ngừng đăng ký mới. Cuối năm đó, thư viện AI Ultralytics bị chèn mã đào tiền ảo ngay trong bản chính thức.
>
> Công cụ quét chỉ ra được dấu hiệu, nhưng người phân tích vẫn phải tự tổng hợp. Vì vậy nhóm em làm một agent tự chọn công cụ theo dấu hiệu của từng gói, gom bằng chứng rồi viết báo cáo."

## Nguồn

1. Check Point, *PyPI Inundated by Malicious Typosquatting Campaign*, 28/3/2024: https://blog.checkpoint.com/securing-the-cloud/pypi-inundated-by-malicious-typosquatting-campaign/
2. BleepingComputer, *PyPI suspends new user registration to block malware campaign*: https://www.bleepingcomputer.com/news/security/pypi-suspends-new-user-registration-to-block-malware-campaign/ (*)
3. The Hacker News, *PyPI Halts Sign-Ups Amid Surge of Malicious Package Uploads*: https://thehackernews.com/2024/03/pypi-halts-sign-ups-amid-surge-of.html (*)
4. ReversingLabs, bài phân tích vụ Ultralytics, 9/12/2024: https://www.reversinglabs.com/blog/compromised-ultralytics-pypi-package-delivers-crypto-coinminer
5. PyPI Blog, *Supply-chain attack analysis: Ultralytics*, 11/12/2024: https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/

(*) Mới đọc qua kết quả tìm kiếm vì trang chặn truy cập tự động. **Cần mở bằng trình duyệt để kiểm lại** ngày 28/3/2024, con số "khoảng 10 giờ" và tiêu đề bài trước khi trích dẫn, rồi xoá ghi chú này.
