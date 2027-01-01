// SPDX-License-Identifier: AGPL-3.0-only

import { lang, locale, switchLang, t } from "./i18n";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { severities, severityName, type Severity, type Task } from "./api";

const paths: Record<string, string> = {
  grid: "M4 4h6v7H4zM14 4h6v4h-6zM14 12h6v8h-6zM4 15h6v5H4z",
  target: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 5a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
  bug: "M8 8a4 4 0 0 1 8 0v7a4 4 0 0 1-8 0zM4 9h4M16 9h4M3 14h5M16 14h5M5 20l4-3M19 20l-4-3M9 3l1 2M15 3l-1 2",
  nodes: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
  plug: "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  alert: "M12 4l9 16H3zM12 10v4M12 17.5v.5",
  key: "M15 9a4 4 0 1 0-3.9 3L4 19v2h3v-2h2v-2h2l1.3-1.3A4 4 0 0 0 15 9z",
  check: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12l3 3 5-6",
  gear: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1",
  out: "M9 4H4v16h5M16 8l4 4-4 4M20 12H9",
  plus: "M12 5v14M5 12h14",
  play: "M7 5l12 7-12 7z",
  chevron: "M9 6l6 6-6 6",
  back: "M15 6l-6 6 6 6",
  x: "M6 6l12 12M18 6L6 18",
  upload: "M12 16V4M7 9l5-5 5 5M4 20h16",
  git: "M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9",
  box: "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9",
  globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  link: "M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1",
};

/** Tên từng ngôn ngữ viết bằng chính nó nên không dịch. */
export const LangSwitch = () => (
  <div className="segmented lang" role="group" aria-label={t("Ngôn ngữ")}>
    {(["vi", "en"] as const).map((l) => (
      <button key={l} type="button" className={lang === l ? "on" : ""} aria-pressed={lang === l} onClick={() => switchLang(l)}>{l === "vi" ? "Tiếng Việt" : "English"}</button>
    ))}
  </div>
);

export const Logo = () => (
  <span className="brand"><img src="/logo.svg" alt="" width={32} height={32} />Crewduva Scan</span>
);

export function Icon({ name }: { name: string }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={paths[name]} />
    </svg>
  );
}

export function Page({ title, sub, back, actions, children }: { title: ReactNode; sub?: ReactNode; back?: [string, string]; actions?: ReactNode; children: ReactNode }) {
  return (
    <>
      {back && <a className="back" href={back[0]}><Icon name="back" />{back[1]}</a>}
      <header className="page-head">
        <div>
          <h1>{title}</h1>
          {sub && <p>{sub}</p>}
        </div>
        {actions && <div className="actions">{actions}</div>}
      </header>
      {children}
    </>
  );
}

export const Badge = ({ severity }: { severity: Severity }) => <span className={`badge sev-${severity}`}>{severityName[severity]}</span>;

const statusName = { queued: t("Đang chờ"), running: t("Đang quét"), done: t("Xong"), failed: t("Lỗi"), canceled: t("Đã hủy") };
export const Status = ({ value }: { value: Task["status"] }) => <span className={`badge st-${value}`}>{statusName[value]}</span>;

export type Counts = Partial<Record<Severity, number>>;

/** Thanh tỷ lệ mức độ; số đi kèm bằng chữ nên không chỉ dựa vào màu. */
export function SeverityBar({ counts }: { counts: Counts }) {
  const total = severities.reduce((sum, s) => sum + (counts[s] ?? 0), 0);
  const label = severities.filter((s) => counts[s]).map((s) => `${counts[s]} ${severityName[s].toLowerCase()}`).join(", ");
  return (
    <span className="sevbar" role="img" aria-label={label || t("Không có phát hiện")} title={label}>
      {total > 0 && severities.map((s) => (counts[s] ? <i key={s} className={`sev-${s}`} style={{ flexGrow: counts[s] }} /> : null))}
    </span>
  );
}

export const SeverityCounts = ({ counts }: { counts: Counts }) => (
  <span className="counts">
    {severities.filter((s) => counts[s]).map((s) => (
      <span key={s} className={`count sev-${s}`} title={severityName[s]}>{counts[s]} <small>{severityName[s]}</small></span>
    ))}
  </span>
);

export const Empty = ({ title, children }: { title?: string; children?: ReactNode }) => (
  <div className="empty">
    {title && <strong>{title}</strong>}
    {children}
  </div>
);
export const ErrorNote = ({ text }: { text: string }) => (text ? <p className="error" role="alert">{text}</p> : null);
export const when = (iso: string) => new Date(iso).toLocaleString(locale, { hour: "2-digit", minute: "2-digit", day: "2-digit", month: "2-digit" });
export const ago = (iso: string) => {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return t("vừa xong");
  if (s < 3600) return t("{0} phút trước", Math.floor(s / 60));
  if (s < 86400) return t("{0} giờ trước", Math.floor(s / 3600));
  return t("{0} ngày trước", Math.floor(s / 86400));
};
export const num = (n: number) => n.toLocaleString(locale);

/** Hộp thoại dùng thẻ dialog: tự giữ focus và đóng bằng Esc. */
export function Dialog({ title, onClose, side, children }: { title: ReactNode; onClose: () => void; side?: boolean; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => ref.current?.showModal(), []);
  return (
    <dialog ref={ref} className={side ? "drawer" : "modal"} onClose={onClose} onClick={(e) => e.target === ref.current && ref.current?.close()}>
      <div className="dialog-body">
        <header className="dialog-head">
          <h2>{title}</h2>
          <button className="icon-button" aria-label={t("Đóng")} onClick={() => ref.current?.close()}><Icon name="x" /></button>
        </header>
        {children}
      </div>
    </dialog>
  );
}

/** Chạy một thao tác, giữ thông báo lỗi và chặn bấm hai lần. */
export function useAction() {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return { error, busy, run };
}
