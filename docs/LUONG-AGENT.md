# Luồng quyết định của agent (bản có triage)

Áp dụng khi `agent.triage: true` trong `config.yaml`. Đặt `false` (hoặc `--triage off`) để chạy lại luồng tuần tự cũ khi so sánh.

## 1. Sơ đồ khối

Ảnh để chèn slide: `docs/luong-agent.png`.

```mermaid
flowchart TD
    A[/"Gói PyPI: .tar.gz / .whl"/] --> B["Giải nén an toàn<br/>chặn path traversal, zip bomb"]
    B --> C["read_metadata<br/>AST setup.py, PKG-INFO, danh sách file"]
    C --> D["Triage: regex tìm lời gọi nhạy cảm<br/>cho điểm + chỉ ra file:dòng đáng xem"]
    D --> E{"Mức nghi ngờ?"}
    E -->|"low: tối đa 4 bước"| F1["Mở: hash_lookup, check_typosquat"]
    E -->|"medium: tối đa 8 bước"| F2["Mở thêm: semgrep_scan, guarddog_scan,<br/>read_file, decode_string"]
    E -->|"high: tối đa 12 bước"| F3["Mở thêm: fuzzy_similarity"]
    F1 --> G["SLM chọn MỘT tool trả lời câu hỏi còn mở<br/>hoặc trả final_answer"]
    F2 --> G
    F3 --> G
    G -->|"gọi tool"| H["Registry (allowlist) chạy tool<br/>tool trả JSON, cắt gọn thành Observation"]
    H --> I{"Đã đủ bằng chứng<br/>kết luận độc?"}
    I -->|"chưa, dấu hiệu mạnh hơn"| J["Nâng mức, mở thêm tool"]
    J --> G
    I -->|"chưa"| G
    I -->|"đủ: dừng sớm"| K["SLM viết báo cáo JSON (final_answer)"]
    G -->|"final_answer"| K
    K --> L["Hậu kiểm bằng code (finalize)<br/>bỏ nhận định không có bằng chứng từ tool"]
    L --> M{"Verdict là malicious?"}
    M -->|"có"| N["Sinh luật YARA từ IOC và mã đã có bằng chứng<br/>đo TPR/FPR, tự chỉnh tối đa 3 lần"]
    M -->|"không"| O[/"Báo cáo JSON + Markdown, nhật ký .jsonl"/]
    N --> O
    DB1[("OSV, VirusTotal,<br/>OTX, PyPI")] -.->|"chỉ hash / tên gói"| H
    DB2[("Rule Semgrep, GuardDog,<br/>chỉ mục fuzzy")] -.-> H
    DB3[("Bộ mẫu độc + gói sạch")] -.-> N
    classDef llm fill:#fde7c8,stroke:#b8691b,color:#222;
    classDef code fill:#e3edf7,stroke:#4a6d8c,color:#222;
    class G,K llm;
    class B,C,D,F1,F2,F3,H,J,L,N code;
```

Màu cam là bước dùng SLM (Qwen2.5-7B, tốn token). Màu xanh là code Python thường, không tốn token.

## 2. Ai quyết định cái gì

| Quyết định | Ai làm | Dựa vào |
|---|---|---|
| Gói đáng nghi tới mức nào | Code (triage) | `read_metadata` + regex trên file mã |
| Được dùng những tool nào, tối đa mấy bước | Code | Mức nghi ngờ hiện tại |
| **Gọi tool nào tiếp theo, với tham số gì** | **SLM** | Tín hiệu triage và các Observation đã có |
| Nâng mức nghi ngờ | Code | Kết quả tool vừa chạy |
| Dừng sớm | Code | Quy tắc ở mục 3 |
| Verdict, mô tả hành vi, IOC, ATT&CK | SLM viết, code kiểm lại | Observation |

Nói đúng mức: agent không tự do hoàn toàn. Code đặt khung (tool nào mở, khi nào dừng), SLM quyết định trong khung đó. Lý do là model 7B hay đi lạc và gọi lặp khi được chọn tự do trong cả danh sách tool.

## 3. Khi nào dừng sớm

Dừng khi có **một** trong ba điều kiện:

1. `hash_lookup`: OSV có mã `MAL-` cho **đúng tên gói đang phân tích**.
2. Triage đang ở mức high **và** Semgrep có rule ERROR kèm loại hành vi, nằm trong file tự chạy (`setup.py`, `__init__.py`).
3. Triage đang ở mức high **và** GuardDog kích hoạt một rule trong danh sách mạnh (`STRONG_GUARDDOG` trong `agent/triage.py`: reverse shell, gửi thông tin máy, base64 rồi exec, gọi mạng trong setup.py...).

Bản đầu dùng điều kiện "GuardDog ≥ 2 issue". Đo trên gói sạch của repo (GuardDog 3.2.0, 23/12/2026) thì điều kiện đó sai, vì GuardDog 3.x đếm cả rule `capability-*` ("gói có đọc file", "gói có gọi mạng") là issue:

| Quy tắc dừng sớm nhờ scanner | 25 gói sạch eval | 29 gói sạch train |
|---|---|---|
| Bản đầu: GuardDog ≥ 2 issue hoặc Semgrep ERROR ở file bất kỳ | báo nhầm 11 | báo nhầm 15 |
| Bản hiện tại | 0 | 0 |

Danh sách rule mạnh được chọn sau khi đã nhìn kết quả trên chính 54 gói này, nên con số 0 là lạc quan. Đo lại ngày 24/12 trên 58 gói sạch mới thì **5 gói bị dừng sớm nhầm (8,6%)**, đều do rule GuardDog (`reports/triage-goi-sach-moi.md`). Chưa sửa, chờ số trên mẫu độc mới. **Chưa đo trên mẫu độc**: phải chạy `scripts/triage_stats.py` trong VM (xem `docs/DO-TRUOC-SAU.md`).

## 4. Các tool liên kết với nhau thế nào

Tool không gọi nhau. Kết quả của tool này trở thành **lý do** để SLM chọn tool kia.

| Tool | Câu hỏi nó trả lời | Kết quả dẫn tới |
|---|---|---|
| `read_metadata` | Gói có gì, `setup.py` có ghi đè lệnh cài không? | Triage, luôn chạy đầu tiên |
| `check_typosquat` | Tên có nhái gói nổi tiếng không? | Tên nhái thì tra `hash_lookup`, xem kỹ `setup.py` |
| `hash_lookup` | Đã có ai báo gói này độc chưa? | Có `MAL-` thì dừng sớm. Không có thì chưa kết luận được gì |
| `semgrep_scan` | Có đoạn mã khớp mẫu độc nhóm tự viết không? | Có file:dòng để `read_file`; ERROR có thể dừng sớm |
| `guarddog_scan` | Có khớp rule cộng đồng của DataDog không? | Như trên; nguồn độc lập với Semgrep |
| `read_file` | Dòng mã bị nghi thực sự làm gì? | Thấy chuỗi mã hoá thì `decode_string` |
| `decode_string` | Chuỗi base64/hex giấu cái gì? | Ra URL/IP thì thành IOC và nâng mức |
| `fuzzy_similarity` | Giống mẫu độc đã biết họ nào? | Gợi ý tên họ |
| `yara_generate_test` | Luật có bắt đúng họ và không bắt nhầm không? | Chạy sau báo cáo |

Ví dụ một đường đi: triage thấy `exec` + `b64decode` trong `x/__init__.py` nên xếp high. SLM gọi `semgrep_scan` để xác nhận. Semgrep báo ERROR ở đúng file đó. Dừng sớm, viết báo cáo, sinh YARA. Tổng cộng SLM chỉ gọi 1 tool thay vì 8–10.

Random Forest không có trong bảng này vì nhóm đã bỏ hẳn (`docs/TRA-LOI-GOP-Y.md` mục 5).

## 5. JSON từ đâu ra

Có 4 loại JSON, đừng lẫn với nhau:

1. **Lệnh của SLM**: `{"thought", "action", "action_input"}`. Ollama chạy với `format="json"` nên model bị ép sinh JSON hợp lệ. Code đọc và kiểm tra tên tool.
2. **Kết quả tool**: hàm Python `run()` của từng tool trả dict. Riêng GuardDog và Semgrep là chương trình ngoài, tự in JSON (`--output-format json`, `--json`), code đọc rồi rút gọn. SLM không sinh ra phần này.
3. **Báo cáo**: SLM điền theo schema, sau đó `finalize()` kiểm lại và bỏ nhận định không có bằng chứng.
4. **Nhật ký** `logs/*.jsonl`: code ghi, mỗi dòng một bước.
