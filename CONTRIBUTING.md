# Đóng góp

## Giấy phép

Dự án phát hành theo **AGPL-3.0-only** (xem [LICENSE](LICENSE)). Người duy trì dự định cấp thêm giấy phép thương mại cho doanh nghiệp không dùng được AGPL.

Muốn vậy, người duy trì phải có quyền cấp lại phần bạn viết. Vì thế **chưa nhận đóng góp mã từ bên ngoài cho tới khi có thỏa thuận đóng góp (CLA)** được luật sư soạn. Báo lỗi và đề xuất thì luôn được chào đón.

## Khi sửa mã

- File mới mở đầu bằng `SPDX-License-Identifier: AGPL-3.0-only`.
- Thư viện và plugin chỉ được dùng MIT, Apache-2.0, BSD, ISC. Giấy phép thương mại kèm theo AGPL không thể chứa mã copyleft của người khác.
- Trước khi gửi: `go test ./...`, `npm --prefix web run build`, `node scripts/licenses.mjs`.
