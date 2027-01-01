#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Chạy thử một bản cài đang chạy: đăng nhập, tải mã lên, quét, quét kho git.

Dùng: python3 scripts/e2e.py http://127.0.0.1:4200 .env
"""
import io, json, sys, time, uuid, zipfile, http.cookiejar, urllib.error, urllib.request

base, envfile = sys.argv[1], sys.argv[2]
env = dict(line.strip().split("=", 1) for line in open(envfile) if "=" in line)
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def fail(message):
    # Trên GitHub Actions, dòng "::error::" hiện thành chú thích đọc được mà không cần mở log.
    print("::error::" + message.replace("\n", " ")[:400])


def call(path, body=None, headers=None, raw=None):
    data = raw if raw is not None else None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + "/api" + path, data=data, headers={"X-Crewduva": "1", **(headers or {})})
    try:
        with opener.open(req, timeout=60) as res:
            return json.load(res)
    except urllib.error.HTTPError as e:
        message = f"{path}: {e.code} {e.read().decode()[:300]}"
        fail(message)
        raise SystemExit(message)


def upload(name, files):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        for path, content in files.items():
            z.writestr(path, content)
    return call("/targets/source?name=" + name, raw=archive.getvalue(), headers={"Content-Type": "application/zip"})["id"]


def scan(target, plugin):
    task = call("/tasks", {"targetId": target, "plugin": plugin})["id"]
    for _ in range(600):
        row = next(t for t in call("/tasks") if t["id"] == task)
        if row["status"] not in ("queued", "running"):
            print(f'{plugin:14} {row["status"]:7} {row["found"]} {row["error"] or ""}'[:200])
            return row
        time.sleep(2)
    raise SystemExit(plugin + ": quá thời gian")


call("/login", {"email": env["CREWDUVA_ADMIN_EMAIL"], "password": env["CREWDUVA_ADMIN_PASSWORD"]})
source = upload("e2e-" + uuid.uuid4().hex[:6], {
    "main.go": 'package main\n\nimport (\n\t"crypto/md5"\n\t"fmt"\n)\n\nfunc main() { fmt.Println(md5.Sum(nil)) }\n',
    "go.mod": "module x\n\ngo 1.22\n",
    "app.py": "import subprocess\ndef f(x):\n    subprocess.call(x, shell=True)\n",
    # Khóa giả, ghép lúc chạy để không thành "bí mật" nằm sẵn trong kho mã này.
    "deploy.env": "GITHUB_TOKEN=ghp_" + "wWPw5k4aXcaT4fNP0UcnZwJUVFk6LO0pINUx\n",
    "Dockerfile": "FROM alpine:latest\nUSER root\n",
})
rows = [scan(source, p) for p in ("gitleaks", "gosec", "bandit", "trivy-config")]
repo = call("/targets", {"kind": "git", "value": "https://github.com/OWASP/NodeGoat"})["id"]
rows.append(scan(repo, "gitleaks"))
bad = [r for r in rows if r["status"] != "done" or not r["found"]]
for r in bad:
    fail(f'{r["plugin"]}: {r["status"]}, {r["found"]} findings. {r["error"] or ""}')
sys.exit(1 if bad else 0)
