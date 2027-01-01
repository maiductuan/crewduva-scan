#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Sinh plugins/sast-rules.yml: luật SAST C/C++ của Crewduva Scan cho ast-grep (ngôn ngữ khác do sastops lo).

Chạy: python3 scripts/gen-sast-rules.py
Đây là khớp mẫu cú pháp, không theo dấu dữ liệu: báo chỗ đáng xem, không
khẳng định khai thác được. Mỗi luật có đoạn mã thử trong internal/sandbox/testdata/sast.
"""
import json
from pathlib import Path

rules = []


def rule(rid, language, severity, message, matcher, constraints=None, utils=None):
    r = {"id": rid, "language": language, "severity": severity, "message": message, "rule": matcher}
    if constraints:
        r["constraints"] = constraints
    if utils:
        r["utils"] = utils
    rules.append(r)


def arity(head, first, most=3):
    """Mẫu "$$$" sau dấu phẩy đòi phải có dấu phẩy, nên liệt kê từng số đối số."""
    return [f"{head}({', '.join([first] + [f'$X{i}' for i in range(n)])})" for n in range(most + 1)]


def call(context, selector):
    return {"pattern": {"context": context, "selector": selector}}


def not_literal(*kinds):
    return {"not": {"any": [{"kind": k} for k in kinds]}}


# C và C++
for prefix, lang in (("c", "C"), ("cpp", "Cpp")):
    def fn(code):
        return call(f"void f() {{ {code}; }}", "call_expression")
    rule(f"{prefix}-unsafe-string", lang, "error", "Hàm không giới hạn độ dài, dễ tràn bộ đệm; dùng bản có n",
         {"any": [fn("strcpy($A, $B)"), fn("strcat($A, $B)"), *[fn(x) for x in arity("sprintf", "$A")[1:]], fn("gets($A)")]})
    rule(f"{prefix}-command-injection", lang, "error", "Lệnh shell từ biến", {"any": [fn("system($C)"), fn("popen($C, $M)")]},
         {"C": not_literal("string_literal")})

header = "# SPDX-License-Identifier: AGPL-3.0-only\n# Sinh bằng scripts/gen-sast-rules.py, đừng sửa tay.\n"
# JSON là YAML hợp lệ; mỗi luật một tài liệu.
Path(__file__).parent.parent.joinpath("plugins/sast-rules.yml").write_text(
    header + "\n---\n".join(json.dumps(r, ensure_ascii=False) for r in rules) + "\n")
print(len(rules), "luật")
