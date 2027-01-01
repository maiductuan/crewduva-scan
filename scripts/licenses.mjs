// Chặn thư viện có giấy phép ngoài danh sách và ghi THIRD_PARTY_NOTICES.md.
// Chạy từ thư mục platform: node scripts/licenses.mjs [--write]
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const PERMISSIVE = new Set(["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD"]);
// Chỉ dùng lúc build, không đi theo sản phẩm, đã được xem xét.
const BUILD_ONLY = { "MPL-2.0": /^lightningcss(-|$)/ };

const licenseFile = (dir) => {
  const name = existsSync(dir) && readdirSync(dir).find((f) => /^(licen[cs]e|copying)/i.test(f));
  return name ? readFileSync(join(dir, name), "utf8") : "";
};
const identify = (text) =>
  /GNU (AFFERO |LESSER |LIBRARY )?GENERAL PUBLIC|Server Side Public|Commons Clause|Business Source/i.test(text) ? "nguy hiểm"
  : /Apache License/.test(text) ? "Apache-2.0"
  : /Permission is hereby granted/.test(text) ? "MIT"
  : /Redistribution and use in source and binary/.test(text) ? "BSD-3-Clause"
  : "không rõ";

const bad = [];
const shipped = [];

const goList = execFileSync("go", ["list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}", "./cmd/..."], { encoding: "utf8" });
for (const line of new Set(goList.split("\n").filter(Boolean))) {
  const [name, version, dir] = line.split("\t");
  const text = licenseFile(dir);
  const license = identify(text);
  if (!PERMISSIVE.has(license)) bad.push(`go ${name}@${version}: ${license}`);
  shipped.push({ name, version, license, text });
}

for (const [path, info] of Object.entries(JSON.parse(readFileSync("web/package-lock.json", "utf8")).packages)) {
  if (!path) continue;
  const name = path.split("node_modules/").pop();
  const license = info.license ?? "không rõ";
  const buildOnly = info.dev && BUILD_ONLY[license]?.test(name);
  if (!PERMISSIVE.has(license) && !buildOnly) bad.push(`npm ${name}@${info.version}: ${license}`);
  if (!info.dev) shipped.push({ name, version: info.version, license, text: licenseFile(join("web", path)) });
}

for (const s of shipped) if (!s.text) bad.push(`${s.name}: không tìm thấy file giấy phép để ghi công`);
if (bad.length) {
  console.error("Giấy phép không đạt:\n  " + bad.join("\n  "));
  process.exit(1);
}
// Gói đóng sẵn nhiều thư viện trong một file; ghi công theo NOTICE và danh sách đi kèm của nó.
for (const s of shipped) {
  if (s.name !== "swagger-ui-dist") continue;
  for (const extra of ["NOTICE", "swagger-ui-es-bundle.js.LICENSE.txt"]) s.text += "\n" + readFileSync(join("web/node_modules", s.name, extra), "utf8");
}
shipped.sort((a, b) => a.name.localeCompare(b.name));
const notices = "# Thư viện bên thứ ba đi kèm sản phẩm\n\nGo standard library (BSD-3-Clause) và:\n\n" +
  shipped.map((s) => `## ${s.name} ${s.version} (${s.license})\n\n\`\`\`\n${s.text.trim()}\n\`\`\`\n`).join("\n") +
  // Phần có trong image Docker, ngoài mã của dự án.
  "\n## Logo công cụ\n\n" +
  "Logo trong `web/public/tools/` là ảnh đại diện trên GitHub của Aqua Security, Gitleaks, securego, ProjectDiscovery, ZAP, ast-grep và logo trong kho mã của OSV-Scanner, Bandit. " +
  "Đây là nhãn hiệu của chủ sở hữu, chỉ dùng để chỉ tên công cụ, không ngụ ý được bảo trợ, và không thuộc giấy phép AGPL của dự án.\n" +
  "\n## Image Docker\n\n" +
  "- Docker CLI (Apache-2.0), lấy từ image `docker:29-cli`: https://github.com/docker/cli\n" +
  "- Nền `distroless/static-debian12` (Apache-2.0, https://github.com/GoogleContainerTools/distroless), gồm các gói dữ liệu của Debian: " +
  "ca-certificates (MPL-2.0), tzdata (phạm vi công cộng), netbase và base-files (GPL-2.0, chỉ file cấu hình, không liên kết với mã của dự án).\n";
if (process.argv.includes("--write")) writeFileSync("THIRD_PARTY_NOTICES.md", notices);
else if (!existsSync("THIRD_PARTY_NOTICES.md") || readFileSync("THIRD_PARTY_NOTICES.md", "utf8") !== notices) {
  console.error("THIRD_PARTY_NOTICES.md đã cũ: chạy node scripts/licenses.mjs --write");
  process.exit(1);
}
console.log(`Giấy phép đạt: ${shipped.length} thư viện đi kèm sản phẩm.`);
