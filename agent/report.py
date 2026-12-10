"""Xuất báo cáo Markdown từ báo cáo JSON của một mẫu PyPI."""

import argparse
import json
from pathlib import Path


SECTIONS = {
    "package": "Thông tin gói",
    "verdict": "Kết luận",
    "family": "Họ và loại hành vi",
    "behaviors": "Hành vi và bằng chứng",
    "iocs": "Chỉ dấu xâm nhập (IOC)",
    "attack": "MITRE ATT&CK",
    "yara_rule": "Luật YARA",
    "yara_test": "Kết quả thử YARA",
    "unknowns": "Điểm chưa xác minh",
    "stats": "Thống kê lần chạy",
}


def render_markdown(report: dict) -> str:
    """Chuyển các trường trong schema mục 5 thành báo cáo Markdown."""
    if not isinstance(report, dict):
        raise ValueError("Báo cáo JSON phải là một object")

    lines = ["# Báo cáo phân tích gói PyPI", ""]

    for key, title in SECTIONS.items():
        lines.extend([f"## {title}", ""])
        value = report.get(key)

        if value is None or value == "":
            lines.append("Chưa có dữ liệu.")
        elif value == []:
            lines.append("Danh sách trống.")
        else:
            text = value if isinstance(value, str) else json.dumps(
                value, ensure_ascii=False, indent=2
            )
            # Hiển thị IOC, snippet và luật YARA dưới dạng văn bản nguyên gốc.
            lines.extend("    " + line for line in text.splitlines())

        lines.append("")

    return "\n".join(lines)


def export_markdown(source: Path) -> Path:
    """Đọc file JSON và ghi file Markdown cùng tên, cùng thư mục."""
    if source.suffix.lower() != ".json":
        raise ValueError("Chọn file báo cáo .json của một mẫu")

    report = json.loads(source.read_text(encoding="utf-8-sig"))
    target = source.with_suffix(".md")
    target.write_text(render_markdown(report), encoding="utf-8")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Xuất báo cáo JSON sang Markdown")
    parser.add_argument("source", type=Path)
    print(export_markdown(parser.parse_args().source))