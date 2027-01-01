// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState } from "react";

// Ngày trên đường dẫn là ngày theo giờ máy người xem (YYYY-MM-DD).
const day = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
const daysAgo = (n: number) => {
  const d = new Date();
  d.setDate(d.getDate() - n);
  return day(d);
};

const presets = [["1", t("Hôm nay")], ["7", t("7 ngày qua")], ["30", t("30 ngày qua")], ["90", t("90 ngày qua")]] as const;

/** Đổi ngày thành mốc giờ cho API: từ 0 giờ ngày đầu tới hết ngày cuối, theo giờ máy người xem. */
export function instants<T extends { from?: string; to?: string }>(filters: T): T {
  const at = (date: string | undefined, plus: number) => {
    if (!date) return date;
    const d = new Date(`${date}T00:00:00`);
    if (Number.isNaN(d.getTime())) return "";
    d.setDate(d.getDate() + plus);
    return d.toISOString();
  };
  return { ...filters, from: at(filters.from, 0), to: at(filters.to, 1) };
}

/** Lọc theo ngày phát hiện lần đầu. */
export function Period({ from = "", to = "", onChange }: { from?: string; to?: string; onChange: (range: { from: string; to: string }) => void }) {
  const preset = !from && !to ? "" : !to ? presets.find(([n]) => daysAgo(Number(n) - 1) === from)?.[0] : undefined;
  const [custom, setCustom] = useState(false);
  const value = custom || preset === undefined ? "custom" : preset;
  const pick = (next: string) => {
    setCustom(next === "custom");
    if (next === "custom") onChange({ from: from || daysAgo(6), to: to || daysAgo(0) });
    else onChange({ from: next ? daysAgo(Number(next) - 1) : "", to: "" });
  };
  return (
    <>
      <select value={value} onChange={(e) => pick(e.target.value)} aria-label={t("Ngày phát hiện")}>
        <option value="">{t("Mọi thời điểm")}</option>
        {presets.map(([n, label]) => <option key={n} value={n}>{label}</option>)}
        <option value="custom">{t("Chọn ngày…")}</option>
      </select>
      {value === "custom" && (
        <span className="range">
          <input type="date" value={from} max={to || daysAgo(0)} onChange={(e) => onChange({ from: e.target.value, to })} aria-label={t("Từ ngày")} />
          <span aria-hidden="true">–</span>
          <input type="date" value={to} min={from} max={daysAgo(0)} onChange={(e) => onChange({ from, to: e.target.value })} aria-label={t("Đến ngày")} />
        </span>
      )}
    </>
  );
}
