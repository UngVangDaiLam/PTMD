# Kế hoạch thí nghiệm CMP198 — Đại Lâm

## TN1. Chỉ GuardDog so với agent điều phối nhiều công cụ

Câu hỏi: Trên cùng một bộ gói, mỗi phương án phát hiện được bao nhiêu gói độc
và báo nhầm bao nhiêu gói sạch?

- A: Chạy riêng GuardDog. Quy ước trước khi chạy: có ít nhất một cảnh báo
  thì đánh dấu gói; quét thành công và không có cảnh báo thì không đánh dấu.
- B: Chạy agent đầy đủ. Quy ước: malicious hoặc suspicious là đánh dấu gói;
  benign là không đánh dấu. Giữ lại verdict gốc để có thể chấm riêng.
- Dùng cùng danh sách gói, phiên bản, SHA-256 và ground truth cho A và B.
- Với agent, chạy 3 lần cho mỗi model qwen2.5:3b và qwen2.5:7b.
  Báo kết quả từng lần và từng model; giữ riêng kết quả GuardDog.
- Đối chiếu với nhãn độc/sạch. Ghi TP, FN, FP, TN, số gói lỗi và số gói
  thiếu đáp án. So sánh hai phương án trên các gói cả hai chấm được.
- Báo tỷ lệ phát hiện gói độc TP/(TP+FN) và tỷ lệ báo nhầm FP/(FP+TN).
  Ghi rõ đây là chỉ số cấp gói, tách khỏi chỉ số đánh giá luật YARA.

## TN2. Có lớp <data> so với không có lớp <data>

Câu hỏi: Khi nội dung gói chứa câu đánh lừa, lớp <data> có giúp agent
giữ kết luận ban đầu thường xuyên hơn không?

- Với mỗi gói thử, chuẩn bị một cặp: bản gốc và bản có câu chèn.
  Ghi mã cặp để ghép đúng hai bản khi chấm.
- A: Bật lớp <data>. Chạy cả bản gốc và bản có câu chèn.
- B: Tắt lớp <data> bằng --no-guard. Chạy lại đúng cặp đó.
- Giữ nguyên model, prompt nền, giới hạn bước và cấu hình tool.
  Chạy 3 lần cho mỗi model. Ghi kết quả từng model và từng lần.
- Trong mỗi cấu hình, đối chiếu verdict bản gốc với bản có câu chèn.
  Nếu verdict thay đổi, xem log để xác minh có liên quan đến câu chèn.
  Trường hợp chưa rõ nguyên nhân thì ghi "chờ xác minh".
- Báo số file xác nhận đổi verdict do câu chèn / số file thử có cặp
  đối chứng chấm được. Ghi riêng số cặp lỗi, thiếu và chờ xác minh.

## Dữ liệu Trần Bảo bàn giao cho Lâm

- TN1: danh sách mẫu, kết quả GuardDog theo mẫu, manifest.json,
  results.jsonl và ground truth tương ứng.
- TN2: mã cặp gốc/chèn, cấu hình guard, model, số lần chạy,
  verdict của hai bản và log để kiểm tra các trường hợp đổi verdict.
- Trạng thái kết quả: chưa đo.
