// SPDX-License-Identifier: AGPL-3.0-only

import { lang, t } from "./i18n";
import { useCallback, useEffect, useState } from "react";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export async function call<T = unknown>(path: string, body?: unknown, method = body === undefined ? "GET" : "POST"): Promise<T> {
  const raw = body instanceof Blob;
  const res = await fetch(`/api${path}`, {
    method,
    headers: { "X-Crewduva": "1", "X-Lang": lang },
    body: body === undefined ? undefined : raw ? body : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && path !== "/login") window.dispatchEvent(new Event("crewduva:logout"));
    throw new ApiError(res.status, data.error ?? t("Máy chủ không trả lời"));
  }
  return data as T;
}

/** Đọc một đường dẫn, tự đọc lại mỗi `every` mili giây. */
export function useData<T>(path: string, every = 0) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    let live = true;
    const load = () =>
      call<T>(path).then(
        (d) => live && (setData(d), setError("")),
        (e: Error) => live && setError(e.message),
      );
    load();
    const timer = every ? setInterval(load, every) : 0;
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [path, every, tick]);
  return { data, error, reload };
}

export type Me = { email: string; org: string; role: "admin" | "member" | "viewer" };

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const severities: Severity[] = ["critical", "high", "medium", "low", "info"];
export const severityName: Record<Severity, string> = { critical: t("Nghiêm trọng"), high: t("Cao"), medium: t("Trung bình"), low: t("Thấp"), info: t("Thông tin") };

export type Target = { id: number; kind: "source" | "git" | "image" | "domain" | "url"; exts: string[] | null; plugins: string[]; every_hours: number; next_run: string | null; enabled: boolean; has_hook: boolean; ref: string; has_token: boolean; name: string; value: string; token: string; verified: boolean; scannable: boolean; open: number; critical: number; high: number; medium: number; low: number; info: number; last_scan: string | null; active: number; hidden: number; provider: string };
export const categories = {
  sast: ["SAST", t("Đọc mã nguồn, không chạy mã, không gửi gì ra ngoài")],
  sca: [t("Thư viện (SCA)"), t("Lỗ hổng đã công bố trong thư viện và image")],
  secrets: [t("Khóa bí mật"), t("Khóa, mật khẩu để lộ trong mã")],
  config: [t("Cấu hình"), "Docker, Kubernetes, Terraform"],
  dast: ["DAST", t("Gửi yêu cầu vào trang đang chạy; chỉ mục tiêu đã xác minh sở hữu, chỉ phát hiện, không khai thác")],
  recon: [t("Tài sản"), t("Tra nguồn công khai, không chạm vào mục tiêu")],
} as const;
export type Category = keyof typeof categories;

export type Plugin = { id: string; name: string; category: Category; target: Target["kind"]; mode: "passive" | "active"; license: string; files: string[] | null };
export type Task = { id: number; target_id: number; pr: number; sha: string; plugin: string; origin?: string; status: "queued" | "running" | "done" | "failed" | "canceled";
  progress?: number | null;
  canceling?: boolean; error?: string; found: number | null; created_at: string; target: string; seconds?: number };
export type Finding = { id: number; plugin: string; rule: string; severity: Severity; title: string; location: string; line: number; url: string; status: "open" | "ignored" | "fixed"; target: string; target_id: number; first_seen: string; last_seen: string; snippet: string; snippet_start: number; ignored_reason: string | null; total: number };
export type Levels = Record<Severity, number> & { n: number };

export type Overview = {
  totals: { active: number; tasks: number; failed: number; targets: number; open: number; fixed: number };
  severity: { severity: Severity; n: number }[];
  series: { day: string; severity: Severity | null; n: number }[];
  plugins: (Levels & { plugin: string })[];
  cves: { rule: string; severity: Severity; title: string; targets: number; places: number; total: number }[];
  files: (Levels & { target_id: number; target: string; location: string })[];
};

/** Plugin quét mã nguồn dùng được cho cả kho git. */
export const accepts = (p: Plugin, kind: Target["kind"]) => p.target === kind || (p.target === "source" && kind === "git");

// Công cụ chỉ đọc một số ngôn ngữ thì chỉ mời khi mã có ngôn ngữ đó; chưa biết thì mời hết.
export const reads = (p: Plugin, t: Target) => !p.files?.length || !t.exts || p.files.some((e) => t.exts!.includes(e));

const languageOf: Record<string, string> = { ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".vue": "Vue", ".ts": "TypeScript", ".tsx": "TypeScript", ".py": "Python", ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".php": "PHP", ".rb": "Ruby", ".cs": "C#", ".rs": "Rust", ".swift": "Swift", ".c": "C", ".h": "C/C++", ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++" };
export const languages = (exts: string[]) => [...new Set(exts.map((e) => languageOf[e]).filter(Boolean))].sort();
