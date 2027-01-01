// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
/** Không cần quét: thư viện đã cài, bộ nhớ đệm và kết quả build của công cụ. Lockfile vẫn được giữ. */
const skipped = new Set(["node_modules", ".git", ".venv", "venv", "__pycache__", ".DS_Store",
  ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".parcel-cache", ".angular", ".gradle", ".terraform", ".pytest_cache", ".mypy_cache"]);

export type Entry = { path: string; file: Blob };

/** Đường dẫn bên trong thư mục đã chọn, bỏ tên thư mục gốc và những phần không cần quét. */
export const entriesOf = (files: Iterable<File>): Entry[] =>
  Array.from(files, (file) => ({ path: (file.webkitRelativePath || file.name).split("/").slice(1).join("/"), file }))
    .filter(({ path }) => path !== "" && !path.includes("\\") && !path.split("/").some((part) => skipped.has(part)));

const table = Array.from({ length: 256 }, (_, n) => {
  for (let i = 0; i < 8; i++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1;
  return n >>> 0;
});
const crc32 = (data: Uint8Array) => {
  let crc = ~0;
  for (let i = 0; i < data.length; i++) crc = table[(crc ^ data[i]) & 255] ^ (crc >>> 8);
  return ~crc >>> 0;
};

// Một bản ghi của định dạng zip: các số 2 hoặc 4 byte, thứ tự little-endian.
const record = (fields: [bytes: 2 | 4, value: number][]) => {
  const out = new Uint8Array(fields.reduce((sum, [bytes]) => sum + bytes, 0));
  const view = new DataView(out.buffer);
  let at = 0;
  for (const [bytes, value] of fields) {
    if (bytes === 2) view.setUint16(at, value, true);
    else view.setUint32(at, value, true);
    at += bytes;
  }
  return out;
};

// Ba thư mục con chiếm nhiều dung lượng nhất, để người dùng biết cần bỏ gì.
const heaviest = (entries: Entry[]) => {
  const sizes = new Map<string, number>();
  for (const { path, file } of entries) {
    const key = path.split("/").slice(0, -1).slice(0, 2).join("/") || path;
    sizes.set(key, (sizes.get(key) ?? 0) + file.size);
  }
  return [...sizes].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => `${k} (${Math.ceil(v / (1 << 20))} MB)`).join(", ");
};

/** Nén thành file .zip bằng bộ nén có sẵn của trình duyệt. Giới hạn khớp với máy chủ. */
export async function zip(entries: Entry[]): Promise<Blob> {
  if (entries.length === 0) throw new Error(t("Thư mục không có file nào để quét"));
  if (entries.length > 20_000) throw new Error(t("Thư mục có quá 20.000 file"));
  if (entries.reduce((sum, e) => sum + e.file.size, 0) > 500 << 20) throw new Error(t("Thư mục lớn hơn 500 MB. Nặng nhất: {0}. Hãy xóa hoặc chuyển ra ngoài rồi chọn lại.", heaviest(entries)));
  const body: BlobPart[] = [];
  const directory: BlobPart[] = [];
  let offset = 0;
  let directorySize = 0;
  for (const { path, file } of entries) {
    const name = new TextEncoder().encode(path);
    const raw = new Uint8Array(await file.arrayBuffer());
    const packed = new Uint8Array(await new Response(new Blob([raw]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
    // Cờ 0x800: tên file là UTF-8. 8: nén deflate. 0x21: ngày 1/1/1980.
    const shared: [2 | 4, number][] = [[2, 20], [2, 0x800], [2, 8], [2, 0], [2, 0x21], [4, crc32(raw)], [4, packed.length], [4, raw.length], [2, name.length], [2, 0]];
    const local = record([[4, 0x04034b50], ...shared]);
    const central = record([[4, 0x02014b50], [2, 20], ...shared, [2, 0], [2, 0], [2, 0], [4, 0], [4, offset]]);
    body.push(local, name, packed);
    directory.push(central, name);
    offset += local.length + name.length + packed.length;
    directorySize += central.length + name.length;
    if (offset > 100 << 20) throw new Error(t("Nén xong vẫn lớn hơn 100 MB"));
  }
  const end = record([[4, 0x06054b50], [2, 0], [2, 0], [2, entries.length], [2, entries.length], [4, directorySize], [4, offset], [2, 0]]);
  return new Blob([...body, ...directory, end], { type: "application/zip" });
}
