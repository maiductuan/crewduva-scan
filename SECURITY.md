# Security policy

## Reporting a vulnerability

Do not open a public issue. Use the repository's private vulnerability reporting ("Security" tab, "Report a vulnerability"). Include the version, steps to reproduce and the impact you observed.

## In scope

Anything that lets a user read or change another organisation's data, gain more than their role allows, make the server reach internal addresses, run code from a scanned target, or make a scanner send data-changing requests.

## Known limits

The server controls the Docker socket, scanner containers with network have unrestricted egress, and scanner caches are shared within one installation. See the README.

## Báo lỗ hổng (tiếng Việt)

Không mở issue công khai. Dùng chức năng báo lỗ hổng riêng tư của kho mã.
