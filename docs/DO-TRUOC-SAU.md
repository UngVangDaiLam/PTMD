# Đo trước và sau khi sửa luồng agent

Mục tiêu: có bảng token, thời gian, số lần gọi tool của luồng tuần tự cũ và luồng triage, kèm chỉ số chất lượng. Chỉ báo token giảm mà không báo verdict thì chưa trả lời được thầy.

Tất cả chạy **trong VM**, đã `source .venv/bin/activate` và đặt `CMP198_SANDBOX=1`. Mẫu DataDog là zip có mật khẩu: đặt `extract.sample_zip_password: infected` trong `config.yaml` của VM, vì `run_eval` không có tham số mật khẩu.

## Bước 1. Kiểm triage, không dùng LLM (vài phút)

```bash
python -m scripts.triage_stats --password infected --out reports/triage-stats.md
```

Xem hai chỗ trước khi đi tiếp:

- Mẫu độc nào bị xếp **low**: mức này chỉ có Semgrep do code tự chạy, không có GuardDog, nên vẫn dễ lọt. Có thì phải thêm pattern vào `agent/triage.py`.
- Gói sạch nào bị **dừng sớm**: mục tiêu là 0. Với GuardDog 3.2.0: 0/54 trên gói cũ (23/12), nhưng **5/58** trên gói mới (24/12, `reports/triage-goi-sach-moi.md`).

## Bước 2. Chạy 3 mẫu đã báo cáo với thầy

`<id...>` là tên file mẫu bỏ đuôi nén, trùng tên file trong `data/ground_truth/`.

```bash
S="2025-09-19-suyo-v1.1.1 2024-10-14-pyaacv-v0.1 2025-12-28-aiogram-types-v3-v3.0.5"
python -m eval.run_eval --runs 1 --sets malicious --samples $S --triage off --tag truoc
python -m eval.run_eval --runs 1 --sets malicious --samples $S --triage on  --tag sau
python -m eval.run_eval --runs 1 --sets malicious --samples $S --triage on --no-osv --tag sau-khong-osv
```

Lượt thứ ba tắt OSV để xem agent có tự phân tích được không khi không được tra danh sách gói độc.

Nên chạy thử **một mẫu** với luồng mới và đọc nhật ký trước, xem SLM có trích mã E (`E1`, `E2`...) đúng không, rồi mới chạy cả ba lượt.

Trong zsh (Kali mặc định) viết `${=S}` thay cho `$S`, nếu không cả chuỗi bị coi là một tên.

Phải chạy lại cả bản cũ, **không lấy số lượt 6e trong slide** (120.581 token, 2.503 giây cho 3 mẫu) làm mốc "trước". Từ lúc đó tới giờ rule Semgrep và code đã đổi, so như vậy không công bằng.

Cả hai lần chạy đều không có Random Forest (đã bỏ khỏi dự án), nên chênh lệch đo được là do luồng mới (triage, dừng sớm, báo cáo ngắn), không phải do bỏ RF. Sửa lỗi Semgrep trả `requires login` áp dụng cho cả hai luồng.

## Bước 3. Thêm gói sạch

```bash
python -m eval.run_eval --runs 1 --sets benign --limit 5 --triage off --tag truoc-sach
python -m eval.run_eval --runs 1 --sets benign --limit 5 --triage on  --tag sau-sach
```

Thiếu bước này thì không biết luồng mới có báo nhầm nhiều hơn không.

## Bước 4. Ghép bảng

```bash
python -m eval.compare eval/results/<..>_truoc eval/results/<..>_sau eval/results/<..>_sau-khong-osv --out reports/so-sanh-triage.md
python -m eval.compare eval/results/<..>_truoc-sach eval/results/<..>_sau-sach --out reports/so-sanh-triage-sach.md
```

Cột cấu hình có `triage=on` / `triage=off`, lượt tắt OSV có thêm `osv=off`. Bảng "Hiệu quả" có bước, số lần gọi tool, token, giây, RAM. Phần P/R/F1 của hành vi cần chấm tay trong `score/claims_review.csv`.

## Lưu ý khi đọc kết quả

- **OSV làm kết quả đẹp hơn thực tế.** Mọi mẫu eval đều có mã `MAL-` trên OSV, nên tra ra là biết gói độc. Luồng mới đòi thêm bằng chứng trong mã rồi mới dừng, nhưng SLM vẫn nhìn thấy mã `MAL-`. Vì vậy phải báo cả lượt `--no-osv`, đếm số mẫu có OSV trong `stats.early_decision`, và đếm `stats.lookup_only` (kết luận chỉ dựa vào tra cứu).
- **Dừng sớm có thể giảm recall** của hành vi và ATT&CK, vì ít Observation hơn. Token giảm mà recall giảm theo thì phải nói cả hai.
- **Không so TPR/FPR của YARA giữa hai luồng.** Luồng cũ để SLM chỉnh luật ngay trên bộ eval, luồng mới chỉnh trên `data/train` rồi mới chấm trên bộ eval. Trước khi đo, kiểm tra `data/train` có đủ `malicious`, `benign`, `ground_truth`.
- Lần gọi LLM đầu tiên chậm hơn do Ollama nạp model. Chạy thử một gói trước rồi mới đo.
- `yara_post` nằm trong tổng thời gian của luồng mới, luồng cũ thì YARA nằm trong vòng lặp và tốn token.
- 3 mẫu × 1 lần chỉ đủ minh hoạ. Kết luận chung cần nhiều mẫu và 3 lần chạy.
