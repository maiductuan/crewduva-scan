# Crewduva Scan: công cụ quét bảo mật mã nguồn mở, tự cài

[English](README.md) · Tiếng Việt

Quét SAST, thư viện (SCA), khóa bí mật, container image, cấu hình hạ tầng và DAST thụ động; gom về một bảng điều khiển. Giao diện tiếng Việt và tiếng Anh. Tài liệu API (Swagger UI): `http://localhost:4200/docs.html`.

Chạy các công cụ quét mã nguồn mở trên kho git, thư mục mã, image, tên miền và URL của bạn. Tự cài trên máy của bạn, không gửi dữ liệu đi đâu.

Bản đầu, chưa nên mở ra Internet. Chưa có AI.

## Cài

Cần Docker và Docker Compose v2.

```bash
./install.sh
```

Lệnh hỏi email quản trị, tạo `.env` với mật khẩu ngẫu nhiên, build và chạy tại http://localhost:4200. Lượt quét đầu của mỗi công cụ tải image của nó; Trivy và Nuclei còn tải cơ sở dữ liệu (vài GB).

Sao lưu: volume `db`, thư mục `crewduva-data/` (có `secret.key` dùng để giải mã khóa đọc kho git) và `.env`.

Đưa sau TLS: đặt `CREWDUVA_SECURE_COOKIE=1` trong `.env`.

## Làm được gì

| Loại | Công cụ |
|---|---|
| Lộ bí mật | Gitleaks |
| Thư viện có lỗ hổng | OSV-Scanner, Trivy (mã và image) |
| SAST | [SastOps](https://github.com/maiductuan/sastops) (JavaScript, TypeScript, Python, Go, Java, Kotlin, PHP, Ruby, C#), gosec (Go), Bandit (Python), ast-grep (C, C++: vài luật cho hàm không an toàn) |
| Cấu hình (Docker, Kubernetes, Terraform) | Trivy |
| Dò tên miền con | Subfinder |
| DAST, chỉ phát hiện | Nuclei, ZAP baseline |

- Quét mã tải lên (.zip), kho git GitHub, GitLab, Gitea (kể cả kho riêng, khóa được mã hóa).
- Cấu hình quét theo từng tài sản: chọn nhiều công cụ, đặt lịch, bật/tắt tự động, quét khi push và khi có pull request hoặc merge request qua webhook GitHub, GitLab hoặc lệnh trong CI, bằng khóa riêng của tài sản đó (`/api/hooks/{id}`). Công cụ không đọc được ngôn ngữ nào trong mã thì bị ẩn hoặc bỏ qua. Xem tiến độ, hủy được.
- Vai trò quản trị, thành viên, chỉ xem.
- Nộp báo cáo SARIF từ CI bằng khóa API.
- Thêm công cụ bằng một file JSON.

## An toàn: đây không phải công cụ tấn công

- **SAST** chỉ đọc mã, trong container không mạng. Mã của bạn không được chạy. File cấu hình công cụ nằm trong mã bị quét (`trivy.yaml`, `.gitleaks.toml`, `.gitleaksignore`, `.bandit`, `osv-scanner.toml`, `.sastops.yml`, `.sastopsignore`) bị bỏ qua; ghi chú trong dòng như `#nosec` hay `sastops-disable` vẫn có tác dụng. Rust và Swift chưa có SAST. Riêng gosec có pha chuẩn bị tải thư viện Go qua `proxy.golang.org`.
- **DAST** chỉ chạy với tên miền đã xác minh bằng bản ghi TXT.
  - Mỗi lượt quét nằm trong một mạng Docker kín. Đường ra duy nhất là proxy gác cổng của Crewduva Scan, chỉ tới đúng máy đó, đúng địa chỉ IP đã kiểm trước khi quét, nên chuyển hướng hay đổi DNS giữa chừng đều không đi đâu được. HTTP thường chỉ cho GET, HEAD, OPTIONS.
  - ZAP quét thụ động, không gửi biểu mẫu.
  - Nuclei chỉ chạy mẫu có mã băm trong `plugins/nuclei-allow.txt`, sinh bằng `tools/nucleiallow` từ nuclei-templates v10.5.5 theo luật chặt (không ghi, không gọi máy khác, không dùng thông tin đăng nhập, không payload). Luật lọc tự động, chưa xem tay hết các mẫu. Không chạy mẫu kiểm TLS.
  - Kiểm thử `-tags images` dựng một máy chủ và thất bại nếu có bất kỳ yêu cầu ghi dữ liệu nào.
- Bạn vẫn phải có quyền quét mục tiêu.

## Rủi ro cần biết trước khi cài

- Máy chủ Crewduva Scan dùng **Docker socket** để dựng container quét. Ai chiếm được máy chủ Crewduva Scan là có quyền root trên máy chủ Docker. Cài trên máy riêng cho việc quét.
- Container cần mạng để dò tên miền, tra thư viện, kéo image và tải cơ sở dữ liệu dùng mạng mở. Image từ registry nội bộ bị từ chối, nhưng chuyển hướng của registry không được kiểm lại.
- Cache công cụ dùng chung giữa các tổ chức trên cùng một bản cài. Một bản cài nên phục vụ một công ty.

## Chạy khi phát triển

Quét DAST cần image `crewduva-scan:local` cho proxy gác cổng: `docker build -t crewduva-scan:local .`

```bash
docker run -d --name crewduva-db -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=crewduva -p 127.0.0.1:55433:5432 -v crewduva-db:/var/lib/postgresql/data postgres:17-alpine
```

```bash
npm --prefix web ci && npm --prefix web run build
```

```bash
DATABASE_URL="postgres://postgres:dev@127.0.0.1:55433/crewduva?sslmode=disable" CREWDUVA_SIGNUP=1 CREWDUVA_SECURE_COOKIE=0 CREWDUVA_PULL=1 go run ./cmd/server
```

Dòng lệnh: `go run ./cmd/crewduva plugins`, `go run ./cmd/crewduva scan gitleaks /duong/dan/ma-nguon`.

## Kiểm thử

```bash
go test ./...
```

Cần database riêng, vì kiểm thử xóa sạch dữ liệu:

```bash
TEST_DATABASE_URL="postgres://postgres:dev@127.0.0.1:55433/crewduva_test?sslmode=disable" go test -tags db ./...
```

Chạy mọi plugin bằng image thật (cần mạng, vài phút đến hàng chục phút):

```bash
go test -tags images -timeout 60m ./internal/sandbox
```

Chạy thử một bản cài đang chạy:

```bash
python3 scripts/e2e.py http://127.0.0.1:4200 .env
```

## Cập nhật danh sách mẫu Nuclei

Bản mẫu được ghim trong `plugins/nuclei.json` (hiện v10.5.5). Muốn nâng: sửa số phiên bản ở đó, tải đúng bản ấy rồi chạy, xem lại thay đổi trước khi dùng:

```bash
go run ./tools/nucleiallow /duong/dan/templates/http > plugins/nuclei-allow.txt
```

## Thêm công cụ

Thêm một file JSON vào `plugins/` (xem `gitleaks.json`, `bandit.json`). Image bắt buộc ghim `@sha256`, giấy phép chỉ nhận MIT, Apache-2.0, BSD, ISC. Đầu ra `sarif`, `zap`, `jsonl` hoặc `json` (kèm `output.mapping`).

## Giấy phép

[AGPL-3.0-only](LICENSE). Nếu bạn sửa mã và cho người khác dùng qua mạng, bạn phải cung cấp mã nguồn bản đã sửa cho họ: đặt `VITE_SOURCE_URL=<địa chỉ mã của bạn>` khi build giao diện để hiện liên kết. Thư viện đi kèm: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Đóng góp: [CONTRIBUTING.md](CONTRIBUTING.md). Báo lỗ hổng: [SECURITY.md](SECURITY.md).

Các công cụ quét được gọi là chương trình riêng, giữ giấy phép riêng của chúng.
