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
    E -->|"low: tối đa 4 bước"| F1["Code tự chạy semgrep_scan, có phát hiện thì nâng mức<br/>Mở: hash_lookup, check_typosquat, read_file"]
    E -->|"medium: tối đa 8 bước"| F2["Mở thêm: semgrep_scan, guarddog_scan,<br/>decode_string"]
    E -->|"high: tối đa 12 bước"| F3["Mở thêm: fuzzy_similarity"]
    F1 --> G["SLM chọn MỘT tool trả lời câu hỏi còn mở<br/>hoặc trả final_answer"]
    F2 --> G
    F3 --> G
    G -->|"gọi tool"| H["Registry (allowlist) chạy tool<br/>phát hiện được đánh mã E1, E2... trong Observation"]
    H --> I{"Đã đủ bằng chứng<br/>kết luận độc?"}
    I -->|"chưa, dấu hiệu mạnh hơn"| J["Nâng mức, mở thêm tool"]
    J --> G
    I -->|"chưa"| G
    I -->|"chỉ có OSV MAL-"| P["Code tự chạy semgrep_scan<br/>đưa kết quả cho SLM xem"]
    P --> G
    I -->|"đủ: dừng sớm"| K["SLM viết báo cáo ngắn (final_answer)<br/>verdict, loại hành vi, mô tả kèm mã E"]
    G -->|"final_answer"| K
    K --> L["Hậu kiểm bằng code<br/>kiểm mã E, điền file, dòng, IOC, ATT&CK, họ<br/>bỏ nhận định không có bằng chứng"]
    L --> M{"Verdict là malicious?"}
    M -->|"có"| N["Sinh luật YARA từ IOC và mã đã có bằng chứng<br/>chỉnh trên data/train tối đa 3 lần<br/>chấm một lần trên bộ eval"]
    M -->|"không"| O[/"Báo cáo JSON + Markdown, nhật ký .jsonl"/]
    N --> O
    DB1[("OSV, VirusTotal,<br/>OTX, PyPI")] -.->|"chỉ hash / tên gói"| H
    DB2[("Rule Semgrep, GuardDog,<br/>chỉ mục fuzzy")] -.-> H
    DB3[("data/train để chỉnh,<br/>bộ eval để chấm")] -.-> N
    classDef llm fill:#fde7c8,stroke:#b8691b,color:#222;
    classDef code fill:#e3edf7,stroke:#4a6d8c,color:#222;
    class G,K llm;
    class B,C,D,F1,F2,F3,H,J,L,N,P code;
```

Màu cam là bước dùng SLM (Qwen2.5-7B, tốn token). Màu xanh là code Python thường, không tốn token.

## 2. Ai quyết định cái gì

| Quyết định | Ai làm | Dựa vào |
|---|---|---|
| Gói đáng nghi tới mức nào | Code (triage) | `read_metadata` + regex trên file mã |
| Được dùng những tool nào, tối đa mấy bước | Code | Mức nghi ngờ hiện tại |
| **Gọi tool nào tiếp theo, với tham số gì** | **SLM** | Tín hiệu triage và các Observation đã có |
| Nâng mức nghi ngờ | Code | Kết quả tool vừa chạy |
| Dừng sớm | Code | Quy tắc ở mục 3, hoặc SLM gọi lặp tool cũ tới lần thứ hai |
| **Verdict, mức tin cậy, loại hành vi, mô tả, chọn bằng chứng** | **SLM** | Bằng chứng có mã E |
| File, dòng, đoạn mã, IOC, ATT&CK, họ | Code điền | Sổ bằng chứng (`agent/evidence.py`), rule đã kích hoạt, chỉ mục fuzzy |
| Luật YARA | Code | IOC và mã có bằng chứng |

Code chỉ can thiệp vào verdict khi SLM nói `malicious` mà không có bằng chứng hoặc chỉ dựa vào khả năng chung (hạ xuống `suspicious/low`), khi SLM nói `malicious` nhưng tự trả lời đoạn mã hợp chức năng gói (hạ xuống `suspicious/medium`), hoặc khi OSV có `MAL-` cho đúng gói mà SLM chỉ nói `suspicious` (nâng lên). SLM nói `benign` trong khi có dấu hiệu mạnh thì verdict giữ nguyên, nhưng báo cáo ghi "cần người xem lại".

Nói đúng mức: agent không tự do hoàn toàn. Code đặt khung (tool nào mở, khi nào dừng), SLM quyết định trong khung đó. Lý do là model 7B hay đi lạc và gọi lặp khi được chọn tự do trong cả danh sách tool.

## 3. Khi nào dừng sớm

Dừng khi có **một** trong ba điều kiện:

1. `hash_lookup`: OSV có mã `MAL-` cho **đúng tên gói đang phân tích**, **và** đã có bằng chứng trong mã (rule Semgrep/GuardDog, chuỗi đã giải mã, hoặc file `.py` đã đọc).
2. Triage đang ở mức high **và** Semgrep có rule ERROR kèm loại hành vi, nằm trong file tự chạy (`setup.py`, `__init__.py`).
3. Triage đang ở mức high **và** GuardDog kích hoạt một rule trong danh sách mạnh (`STRONG_GUARDDOG` trong `agent/triage.py`: reverse shell, gửi thông tin máy, base64 rồi exec, gọi mạng trong setup.py...).

Ở điều kiện 1, nếu chưa có bằng chứng trong mã thì code tự chạy `semgrep_scan` và đưa kết quả cho SLM. Vẫn không thấy gì thì agent được nhắc đọc mã tiếp chứ không bị dừng. Nếu SLM vẫn kết luận độc chỉ nhờ tra cứu thì báo cáo có `stats.lookup_only`.

**Từ 25/12, dừng sớm không còn nghĩa là kết luận ngay.** Code đưa đoạn mã quanh dòng bị cảnh báo (`agent/verify.py`), kèm thời điểm đoạn đó chạy và mô tả của gói. SLM trả lời ba câu trong `check` (dữ liệu gì, đi đâu, có hợp chức năng không), được gọi thêm một lần `read_file` hoặc `decode_string`, rồi mới kết luận. Nếu SLM tự kết luận khi chưa qua bước này thì code cho xem mã và hỏi lại một lần.

Lời nhắc dừng sớm chỉ nói "đã đủ dữ liệu, hãy tự kết luận", không gợi ý nhãn. Vì vậy dừng sớm nhầm trên gói sạch chưa phải là kết luận nhầm.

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
| `hash_lookup` | Đã có ai báo gói này độc chưa? | Có `MAL-` thì code quét mã luôn để tìm bằng chứng. Không có thì chưa kết luận được gì |
| `semgrep_scan` | Có đoạn mã khớp mẫu độc nhóm tự viết không? | Có file:dòng để `read_file`; ERROR có thể dừng sớm |
| `guarddog_scan` | Có khớp rule cộng đồng của DataDog không? | Như trên; nguồn độc lập với Semgrep |
| `read_file` | Dòng mã bị nghi thực sự làm gì? | Thấy chuỗi mã hoá thì `decode_string` |
| `decode_string` | Chuỗi base64/hex giấu cái gì? | Ra URL/IP thì thành IOC và nâng mức |
| `fuzzy_similarity` | Giống mẫu độc đã biết họ nào? | Tên họ trong báo cáo. SLM không gọi thì code tự chạy sau kết luận độc |
| `yara_generate_test` | Luật có bắt đúng họ và không bắt nhầm không? | Code chạy sau báo cáo, SLM không viết luật |

Ví dụ một đường đi: triage thấy `exec` + `b64decode` trong `x/__init__.py` nên xếp high. SLM gọi `semgrep_scan` để xác nhận. Semgrep báo ERROR ở đúng file đó. Dừng sớm, viết báo cáo, sinh YARA. Tổng cộng SLM chỉ gọi 1 tool thay vì 8–10.

Random Forest không có trong bảng này vì nhóm đã bỏ hẳn (`docs/TRA-LOI-GOP-Y.md` mục 5).

## 5. Bằng chứng có mã E

Mỗi phát hiện của tool được code đánh số và ghi thành một dòng:

```
E3 [<tên rule> <mức>] <file>:<dòng> | <mô tả của rule> | <đoạn mã thật>
```

SLM chỉ cần trích `E3`, không chép lại file, dòng hay đoạn mã. Sau đó code kiểm tra:

- Mã E không tồn tại: hành vi đó bị loại, ghi vào `unknowns` và đếm vào `stats.unsupported_claims`.
- IOC không có trong output của tool nào: bị loại.
- Tên họ, ATT&CK, luật YARA do SLM tự viết: bỏ qua, code tự điền.

Giới hạn: code biết bằng chứng **có thật**, chưa biết SLM **diễn giải đúng** đoạn mã đó không. Phần này phải chấm tay.

## 6. Luật YARA được chỉnh và chấm thế nào

1. Code dựng luật từ IOC, dòng mã và lời gọi API có trong gói. Mỗi URL, tên miền, IP có thêm một chuỗi `base64` để bắt biến thể giấu URL.
2. Chỉnh tối đa 3 lần trên `data/train`: bắt nhầm gói sạch thì siết, sót mẫu cùng họ thì nới.
3. Chấm **một lần** trên bộ eval, lấy số này vào báo cáo và không chỉnh tiếp.
4. Chấm thêm một luật chỉ có IOC để so sánh, không đưa vào báo cáo.

Mẫu độc được lọc theo họ, chưa biết họ thì lọc theo loại hành vi. `tpr_other` là TPR không tính chính gói đang phân tích. Thiếu `data/train` thì luật phải chỉnh và chấm trên cùng bộ eval, khi đó `stats.yara_post` có cảnh báo.

## 7. JSON từ đâu ra

Có 4 loại JSON, đừng lẫn với nhau:

1. **Lệnh của SLM**: `{"thought", "action", "action_input"}`. Ollama chạy với `format="json"` nên model bị ép sinh JSON hợp lệ. Code đọc và kiểm tra tên tool.
2. **Kết quả tool**: hàm Python `run()` của từng tool trả dict. Riêng GuardDog và Semgrep là chương trình ngoài, tự in JSON (`--output-format json`, `--json`), code đọc rồi rút gọn. SLM không sinh ra phần này.
3. **Báo cáo**: SLM trả một JSON ngắn (verdict, loại hành vi, mô tả kèm mã E). `agent/evidence.py` mở rộng thành báo cáo đủ schema, rồi `finalize()` kiểm lại và bỏ nhận định không có bằng chứng.
4. **Nhật ký** `logs/*.jsonl`: code ghi, mỗi dòng một bước.
