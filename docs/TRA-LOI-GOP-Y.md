# Trả lời góp ý của thầy sau báo cáo giữa kỳ

Soạn 23/12/2026, cập nhật 24/12 (AI hỗ trợ soạn, nhóm đọc lại trước khi dùng). Trạng thái ghi đúng thực tế: cái gì chưa đo thì ghi chưa đo.

## 1. Tóm tắt góp ý và trạng thái

| Góp ý | Trạng thái |
|---|---|
| Agent chạy tuần tự hết tool, không tự quyết định | Đã sửa: triage, mở tool theo mức nghi ngờ, dừng sớm |
| Tốn token, tốn thời gian | Đã sửa code, **mới chạy thử một mẫu với Ollama** (`docs/DO-TRUOC-SAU.md`) |
| Sơ đồ khối luồng agent | Có: `docs/LUONG-AGENT.md` |
| Liên kết giữa các tool, JSON từ đâu ra | Có: `docs/LUONG-AGENT.md` mục 4 và 7 |
| Đã có LLM còn dùng Random Forest | Đã bỏ hẳn RF khỏi dự án (mục 5) |
| Mẫu còn ít | Đã chọn thêm 75 gói độc và 75 gói sạch, tổng 200 gói, 67 họ (`data/BO-MAU.md` mục 6), **chưa chạy** |
| Các câu hỏi lý thuyết | Mục 2–7 dưới đây |
| Fine-tune SLM để bớt bịa | Chưa làm, lý do ở mục 7 |

**Vì sao trước đây chạy tuần tự?** Prompt cũ ghi cứng "Trình tự: read_metadata -> guarddog_scan, semgrep_scan -> ...", và khi model gọi lặp thì code lại nhắc "gọi một tool chưa dùng". Hai chỗ đó đẩy model đi hết danh sách. Đây là lỗi thiết kế của nhóm, không phải do model.

## 2. Gói PyPI là gì?

PyPI là kho gói chính thức của Python. `pip install X` tải một file từ đó về. Có hai dạng:

| | sdist (`.tar.gz`) | wheel (`.whl`) |
|---|---|---|
| Bản chất | Mã nguồn, chưa build | File zip đã build sẵn, giải nén là dùng được |
| Bên trong | Mã `.py`, `setup.py` / `pyproject.toml`, `PKG-INFO`, README | Mã `.py`, thư mục `*.dist-info` (METADATA, RECORD), có thể có `.so`/`.pyd` |
| Khi cài | pip gọi bước build, tức là **chạy `setup.py`** nếu có | pip chỉ giải nén, **không chạy `setup.py`** |

**Dung lượng:** PyPI mặc định cho tối đa 100 MB mỗi file và 10 GB mỗi project ([PyPI Docs](https://docs.pypi.org/project-management/storage-limits)). Trong bộ dữ liệu của nhóm:

- 54 gói sạch (sdist nén): nhỏ nhất 3 KB, trung vị 38 KB, lớn nhất 7,3 MB; trung vị 34 file mỗi gói.
- 25 mẫu độc eval (zip của DataDog): nhỏ nhất 5 KB, trung vị 6 KB, lớn nhất 308 KB.

Gói độc thường nhỏ vì chỉ cần vài dòng mã, nhưng **nhỏ không có nghĩa là độc**: nhóm cố ý chọn gói sạch cũng nhỏ. Nhóm cũng ưu tiên mẫu độc nhỏ khi chọn, nên con số trên không đại diện cho mọi gói độc trên PyPI.

## 3. Khác gì file `.exe`?

| | `.exe` (PE) | Gói PyPI |
|---|---|---|
| Nội dung | Mã máy | Chủ yếu là mã nguồn Python đọc được |
| Chạy nhờ | Hệ điều hành nạp trực tiếp | Trình thông dịch Python |
| Kích hoạt | Người dùng mở file | Người dùng cài hoặc import |
| Dấu hiệu tĩnh | Import table (`RegOpenKeyA`...), section, entropy, packer | Lời gọi hàm trong mã (`exec`, `subprocess`, `requests.post`), `cmdclass` |
| Công cụ | DIE, PEStudio, IDA/Ghidra | AST, Semgrep, GuardDog |

## 4. Payload kích hoạt khi nào?

1. **Lúc cài** (`pip install` với sdist): mã trong `setup.py` chạy ngay, hoặc chạy qua lớp `cmdclass` ghi đè lệnh `install`. Nạn nhân chưa cần dùng gói đã bị nhiễm.
2. **Lúc import**: mã trong `__init__.py` chạy khi nạn nhân viết `import X`. Đây là cách chính của gói wheel ([JFrog](https://jfrog.com/blog/python-wheel-jacking-in-supply-chain-attacks/)).
3. **Lúc gọi hàm hoặc lệnh** mà gói cung cấp: khó phát hiện hơn vì không tự chạy.
4. **Lúc Python khởi động**: file `.pth` trong `site-packages` có thể chứa dòng `import ...` tự chạy mỗi lần mở Python.

Nạn nhân dính vì gõ nhầm tên (typosquatting), vì công cụ build lấy nhầm gói công khai trùng tên gói nội bộ (dependency confusion), hoặc vì gói thật bị chiếm quyền rồi chèn mã (mẫu `guardrails-ai` trong bộ eval).

## 5. Đã dùng LLM sao còn dùng GuardDog, Semgrep, Random Forest?

**Random Forest: thầy đúng, nhóm đã bỏ hẳn.** RF đoán loại hành vi, việc đó LLM cũng tự làm được khi đọc bằng chứng. RF không quyết định verdict và không chống bịa, nên giữ lại chỉ thêm một bước. Slide giữa kỳ còn nhắc tới RF vì làm trước khi bỏ.

(RF không phải LLM: đó là nhiều cây quyết định bỏ phiếu trên token mã đã đổi thành số, chỉ ra nhãn và xác suất, không sinh chữ.)

**GuardDog, Semgrep: nhóm giữ, vì chúng làm việc khác với LLM.**

| | GuardDog / Semgrep | LLM (Qwen2.5-7B) |
|---|---|---|
| Việc | Quét cả gói, chỉ ra file:dòng khớp mẫu đáng ngờ | Chọn bước tiếp theo, ghép các dấu hiệu, kết luận |
| Mạnh | Nhanh (vài giây mỗi gói), chạy lại ra cùng kết quả | Hiểu ngữ cảnh |
| Yếu | Không hiểu ngữ cảnh: gắn cờ cả keyring, pyyaml là gói sạch | Ngữ cảnh 8192 token, không đọc hết gói lớn; có thể bịa |

- Agent là LLM **cộng với** công cụ. Nhận định của LLM phải trỏ được về kết quả của tool, không có tool thì không có gì để đối chiếu khi nó bịa.
- **Semgrep** tìm mẫu theo cấu trúc cú pháp, dùng 17 rule nhóm tự viết. **GuardDog** là bộ rule có sẵn của DataDog, là nguồn thứ hai không do nhóm viết.
- Agent không bắt buộc chạy cả hai: thường chỉ mở khi triage thấy dấu hiệu, và dừng khi một cái đã đủ xác nhận.

**Cơ chế chống bịa hiện có** nằm ở `agent/evidence.py` và `finalize()` trong `agent/react_loop.py`:

- Mỗi phát hiện của tool có mã E1, E2... kèm file, dòng và đoạn mã thật. SLM chỉ trích mã. Mã không tồn tại thì hành vi bị loại, ghi vào `unknowns`.
- IOC phải có trong output của tool. File, dòng, họ, ATT&CK do code điền.
- SLM nói `malicious` mà không có bằng chứng nào thì code hạ xuống `suspicious/low`.
- Mã ATT&CK phải có thật và khớp tên.
- Luật YARA phải qua kiểm thử mới được đưa vào báo cáo.
- Khi bật triage, luật YARA do code dựng từ IOC và mã trong gói, SLM không viết.

Hạn chế: code kiểm được bằng chứng có thật, chưa kiểm được mô tả của SLM có đúng với đoạn mã đó không. Tỉ lệ bịa thật phải đo bằng `eval/metrics.py` có chấm tay.

## 6. DIE (Detect It Easy) có áp dụng cho PyPI không?

**Không áp dụng trực tiếp.** DIE nhận diện định dạng, compiler, packer của file thực thi và file nén như PE, ELF, Mach-O, APK, ZIP ([trang dự án](https://github.com/horsicq/detect-it-easy)). Đưa file `.whl` vào thì nó chỉ cho biết đây là ZIP, không cho biết mã Python bên trong làm gì. Gói mã nguồn cũng không có import table để lọc `RegOpenKeyA`.

**Nhưng ý tưởng của thầy thì dùng được**, và nhóm đã làm bản tương đương cho mã Python, gọi là triage:

| Với `.exe` | Với gói PyPI (`agent/triage.py`) |
|---|---|
| Import `RegOpenKeyA`, `CreateRemoteThread` | Lời gọi `exec`, `subprocess`, `requests.post`, `os.environ` |
| Entropy cao, có packer | `b64decode`, `marshal.loads`, `zlib.decompress` |
| Đoán chức năng từ nhóm API | Chấm điểm theo tổ hợp: giải mã + chạy + gọi mạng thì lên high ngay |
| Lọc file đáng xem | Trả `hot_files` kèm file:dòng cho agent |

Trường hợp gói có kèm file nhị phân (`.exe`, `.dll`, `.so`), triage chỉ đánh dấu là có, chưa phân tích sâu. DIE hợp với đúng phần đó, có thể là hướng phát triển.

**Hạn chế đã đo:** triage chưa lọc mạnh trên gói sạch "giống độc". Trong 25 gói sạch eval có 12 gói bị xếp high, 13 gói medium, 0 gói low. Lý do là nhóm cố ý chọn gói sạch có gọi mạng, đọc biến môi trường. Xếp high chỉ làm agent được dùng thêm tool, không có nghĩa là kết luận độc.

## 7. Fine-tune Qwen2.5-7B để bớt bịa?

Nhóm chưa làm trong đợt này:

- **Dữ liệu quá ít.** Cần nhiều chuỗi Suy nghĩ – Hành động – Quan sát đúng. Hiện chỉ có vài lần chạy thật, lại theo luồng cũ. 25 mẫu eval không được dùng để train, nếu dùng thì kết quả đánh giá mất giá trị.
- **Tốn máy.** VM hiện chạy CPU, muốn fine-tune phải có GPU.
- **Phải sửa luồng trước.** Fine-tune trên luồng tuần tự cũ là dạy model làm sai kỹ hơn.

Hướng làm sau: chạy luồng mới trên tập train, lọc các lần chạy đúng (khớp đáp án, không có nhận định bị loại), rồi fine-tune bằng LoRA (chỉ train một phần nhỏ tham số) và so tỉ lệ bịa trước/sau trên tập eval.
