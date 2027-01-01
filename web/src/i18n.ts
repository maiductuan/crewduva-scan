// SPDX-License-Identifier: AGPL-3.0-only

import { en } from "./en";

export type Lang = "vi" | "en";

const saved = localStorage.getItem("crewduva.lang");
export const lang: Lang = saved === "vi" || saved === "en" ? saved : navigator.language.startsWith("vi") ? "vi" : "en";
export const locale = lang === "vi" ? "vi-VN" : "en-GB";
document.documentElement.lang = lang;
if (lang === "en") document.title = "Crewduva Scan: self-hosted security scanner";

/** Dịch câu tiếng Việt sang ngôn ngữ đang dùng; {0}, {1}… là chỗ điền giá trị. */
export function t(text: string, ...values: unknown[]): string {
  const out = (lang === "en" && en[text]) || text;
  return values.length ? out.replace(/\{(\d)\}/g, (_, i: string) => String(values[Number(i)])) : out;
}

export function switchLang(next: Lang) {
  localStorage.setItem("crewduva.lang", next);
  location.reload();
}
