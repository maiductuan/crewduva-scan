// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { instants, Period } from "./period";
import { useState } from "react";
import { call, categories, severities, severityName, useData, type Finding, type Me, type Severity } from "./api";
import { IgnoreForm } from "./ignores";
import { nameOf } from "./tools";
import { Badge, Dialog, Empty, ErrorNote, Icon, num, Page, useAction, when } from "./ui";

const statusName = { open: t("Đang mở"), ignored: t("Đã bỏ qua"), fixed: t("Đã khắc phục") };
const hiddenLabel = t("Ẩn theo quy tắc");
type Status = keyof typeof statusName;
type Group = { severity: Severity; plugin: string; rule: string; title: string; n: number; targets: number; total: number };
export type Filters = { severity?: string; status?: string; category?: string; q?: string; target?: string; rule?: string; plugin?: string; from?: string; to?: string };

const query = (f: Record<string, string | number | undefined>) =>
  new URLSearchParams(Object.entries(f).filter(([k, v]) => v !== undefined && (v !== "" || k === "status")) as [string, string][]).toString();

/** Mã quanh dòng lỗi, dòng lỗi được tô và có lời giải thích ngay bên dưới. */
export function Code({ finding: f }: { finding: Pick<Finding, "snippet" | "snippet_start" | "line" | "location" | "severity" | "title"> }) {
  if (!f.snippet) return f.line ? <p className="muted small">{t("Chưa có đoạn mã cho phát hiện này. Quét lại tài sản để lấy.")}</p> : null;
  return (
    <figure className="source">
      <figcaption>{f.location}</figcaption>
      <ol>
        {f.snippet.split("\n").map((text, i) => {
          const line = f.snippet_start + i;
          return (
            <li key={line} className={line === f.line ? "hit-line" : undefined} aria-current={line === f.line || undefined}>
              <span className="ln">{line}</span>
              <code>{text || " "}</code>
              {line === f.line && <p className={`issue sev-${f.severity}`}>{f.title}</p>}
            </li>
          );
        })}
      </ol>
    </figure>
  );
}

function Detail({ finding: f, me, close, change, ruled }: { finding: Finding; me: Me; close: () => void; change: (ids: number[], s: Status) => void; ruled: () => void }) {
  const [hiding, setHiding] = useState(false);
  const canEdit = me.role !== "viewer";
  return (
    <Dialog side title={f.title} onClose={close}>
      <div className="row"><Badge severity={f.severity} /><span className="badge">{f.ignored_reason ? hiddenLabel : statusName[f.status]}</span></div>
      {f.ignored_reason && <p className="note small">{t("Đang ẩn theo quy tắc:")}{" "}{f.ignored_reason}{t(". Gỡ quy tắc ở Cấu hình quét của tài sản hoặc Cài đặt.")}</p>}
      <Code finding={f} />
      <dl>
        <dt>{t("Vị trí")}</dt><dd><code className="block">{f.location}{f.line ? `:${f.line}` : ""}</code></dd>
        <dt>{t("Tài sản")}</dt><dd><a href={`#/assets/${f.target_id}`}>{f.target}</a></dd>
        <dt>{t("Mã lỗi")}</dt><dd>{/^https?:\/\//.test(f.url) ? <a href={f.url} target="_blank" rel="noreferrer noopener">{f.rule} ↗</a> : f.rule}</dd>
        <dt>{t("Công cụ")}</dt><dd>{nameOf(f.plugin)}</dd>
        <dt>{t("Thấy lần đầu")}</dt><dd>{when(f.first_seen)}</dd>
        <dt>{t("Thấy gần nhất")}</dt><dd>{when(f.last_seen)}</dd>
      </dl>
      {canEdit && hiding && <IgnoreForm finding={f} me={me} done={ruled} cancel={() => setHiding(false)} />}
      {canEdit && !hiding && (
        <div className="row">
          {f.status !== "open" && <button className="primary" onClick={() => change([f.id], "open")}>{t("Mở lại")}</button>}
          {f.status !== "fixed" && <button className="primary" onClick={() => change([f.id], "fixed")}>{t("Đánh dấu đã sửa")}</button>}
          {f.status !== "ignored" && <button onClick={() => change([f.id], "ignored")}>{t("Bỏ qua")}</button>}
          {!f.ignored_reason && <button onClick={() => setHiding(true)}>{t("Ẩn bằng quy tắc…")}</button>}
        </div>
      )}
    </Dialog>
  );
}

type RowsProps = { items: Finding[]; picked: Set<number>; pick: (ids: number[], on: boolean) => void; open: (f: Finding) => void; canEdit: boolean; grouped?: boolean };

function Rows({ items, picked, pick, open, canEdit, grouped }: RowsProps) {
  return (
    <table className={grouped ? "instances" : "list"}>
      {!grouped && (
        <thead>
          <tr>
            {canEdit && <th className="tick"><input type="checkbox" aria-label={t("Chọn cả trang")} checked={items.length > 0 && items.every((f) => picked.has(f.id))} onChange={(e) => pick(items.map((f) => f.id), e.target.checked)} /></th>}
            <th>{t("Mức")}</th><th>{t("Phát hiện")}</th><th>{t("Tài sản")}</th><th>{t("Công cụ")}</th>
          </tr>
        </thead>
      )}
      <tbody>
        {items.map((f) => (
          <tr key={f.id} className="clickable" onClick={() => open(f)}>
            {canEdit && <td className="tick" onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={t("Chọn {0}", f.location)} checked={picked.has(f.id)} onChange={(e) => pick([f.id], e.target.checked)} /></td>}
            {!grouped && <td><Badge severity={f.severity} /></td>}
            <td>
              <button className="linklike" onClick={(e) => (e.stopPropagation(), open(f))}>{grouped ? `${f.location}${f.line ? `:${f.line}` : ""}` : f.title}</button>
              {!grouped && <div className="muted small">{f.location}{f.line ? `:${f.line}` : ""}</div>}
            </td>
            <td className="muted small">{f.target}</td>
            {!grouped && <td className="muted small">{nameOf(f.plugin)}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Instances({ filters, version, ...rows }: { filters: Record<string, string | undefined>; version: number } & Omit<RowsProps, "items">) {
  const { data, error } = useData<Finding[]>(`/findings?${query({ ...filters, v: version })}`);
  if (!data) return <p className="muted small pad">{error || t("Đang tải…")}</p>;
  const total = data[0]?.total ?? 0;
  return (
    <div className="expanded">
      <Rows items={data} grouped {...rows} />
      {total > data.length && <p className="muted small pad">{t("Đang hiện")}{" "}{data.length}/{num(total)}{" "}{t("vị trí. Lọc thêm để thu hẹp.")}</p>}
    </div>
  );
}

/** Danh sách phát hiện; dùng cho trang chung và cho từng tài sản. */
export function FindingsView({ me, initial = {} }: { me: Me; initial?: Filters }) {
  const [filters, setFilters] = useState<Filters>({ status: "open", ...initial });
  const [grouped, setGrouped] = useState(true);
  const [page, setPage] = useState(0);
  const [expanded, setExpanded] = useState("");
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [detail, setDetail] = useState<Finding>();
  const [version, setVersion] = useState(0);
  const action = useAction();
  const canEdit = me.role !== "viewer";

  const set = (patch: Filters) => (setFilters({ ...filters, ...patch }), setPage(0), setExpanded(""), setPicked(new Set()));
  const summary = useData<{ severity: Severity; n: number }[]>(`/findings/summary?${query({ ...instants(filters), severity: undefined, v: version })}`);
  const hidden = useData<{ n: number }[]>(`/findings/summary?${query({ ...instants(filters), severity: undefined, status: "suppressed", v: version })}`);
  const hiddenCount = filters.status === "suppressed" ? 0 : (hidden.data?.reduce((sum, row) => sum + row.n, 0) ?? 0);
  const listQuery = query({ ...instants(filters), offset: page * 50, v: version });
  const list = useData<(Group | Finding)[]>(grouped ? `/findings/groups?${listQuery}` : `/findings?${listQuery}`);
  // Khi đổi chế độ xem, dữ liệu cũ còn lại một nhịp; chỉ dùng đúng loại.
  const data = list.data && (list.data.length === 0 || "n" in list.data[0] === grouped) ? list.data : undefined;
  const total = data?.[0]?.total ?? 0;
  const count = (s: Severity) => summary.data?.find((row) => row.severity === s)?.n ?? 0;
  const all = summary.data?.reduce((sum, row) => sum + row.n, 0) ?? 0;

  const pick = (ids: number[], on: boolean) => {
    const next = new Set(picked);
    ids.forEach((id) => (on ? next.add(id) : next.delete(id)));
    setPicked(next);
  };
  const change = (ids: number[], status: Status) =>
    action.run(async () => {
      await call("/findings/status", { ids, status });
      setPicked(new Set());
      setDetail(undefined);
      setVersion((v) => v + 1);
    });
  const rows = { picked, pick, open: setDetail, canEdit };

  return (
    <>
      <div className="chips" role="group" aria-label={t("Lọc theo mức độ")}>
        <button aria-pressed={!filters.severity} onClick={() => set({ severity: "" })}>{t("Tất cả")}{" "}<strong>{num(all)}</strong></button>
        {severities.map((s) => (
          <button key={s} className={`sev-${s}`} aria-pressed={filters.severity === s} onClick={() => set({ severity: filters.severity === s ? "" : s })}>
            <i aria-hidden="true" />{severityName[s]} <strong>{num(count(s))}</strong>
          </button>
        ))}
      </div>
      <div className="toolbar">
        <input type="search" placeholder={t("Tìm theo tiêu đề, file, mã lỗi")} value={filters.q ?? ""} onChange={(e) => set({ q: e.target.value })} aria-label={t("Tìm")} />
        <select value={filters.category ?? ""} onChange={(e) => set({ category: e.target.value })} aria-label={t("Nhóm quét")}>
          <option value="">{t("Mọi nhóm quét")}</option>
          {Object.entries(categories).map(([k, [label]]) => <option key={k} value={k}>{label}</option>)}
        </select>
        <Period from={filters.from} to={filters.to} onChange={set} />
        <select value={filters.status} onChange={(e) => set({ status: e.target.value })} aria-label={t("Trạng thái")}>
          {Object.entries(statusName).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          <option value="">{t("Mọi trạng thái")}</option>
          <option value="suppressed">{hiddenLabel}</option>
        </select>
        <div className="segmented" role="group" aria-label={t("Cách xem")}>
          <button className={grouped ? "on" : ""} aria-pressed={grouped} onClick={() => (setGrouped(true), setPage(0), setPicked(new Set()))}>{t("Theo loại lỗi")}</button>
          <button className={grouped ? "" : "on"} aria-pressed={!grouped} onClick={() => (setGrouped(false), setPage(0), setPicked(new Set()))}>{t("Từng vị trí")}</button>
        </div>
      </div>
      {filters.rule && (
        <div className="bulk">
          <span>{t("Đang lọc theo mã lỗi")}{" "}<code>{filters.rule}</code>{filters.plugin && ` · ${nameOf(filters.plugin)}`}</span>
          <button className="link" onClick={() => set({ rule: "", plugin: "" })}>{t("Bỏ lọc")}</button>
        </div>
      )}
      {hiddenCount > 0 && (
        <p className="muted small">{num(hiddenCount)}{" "}{t("phát hiện khớp bộ lọc đang bị ẩn theo quy tắc.")}{" "}<button className="link" onClick={() => set({ status: "suppressed" })}>{t("Xem")}</button></p>
      )}
      <ErrorNote text={list.error || action.error} />
      {picked.size > 0 && (
        <div className="bulk" role="status">
          <strong>{t("Đã chọn")}{" "}{picked.size}</strong>
          <button disabled={action.busy} onClick={() => change([...picked], "fixed")}>{t("Đã sửa")}</button>
          <button disabled={action.busy} onClick={() => change([...picked], "ignored")}>{t("Bỏ qua")}</button>
          <button disabled={action.busy} onClick={() => change([...picked], "open")}>{t("Mở lại")}</button>
          <button className="link" onClick={() => setPicked(new Set())}>{t("Bỏ chọn")}</button>
        </div>
      )}
      <section className="card flush">
        {!data ? <Empty>{t("Đang tải…")}</Empty> : data.length === 0 ? (
          <Empty title={t("Không có phát hiện nào khớp")}>{t("Đổi bộ lọc, hoặc chạy một lượt quét từ trang tài sản.")}</Empty>
        ) : grouped ? (
          (data as Group[]).map((g) => {
            const key = `${g.severity}|${g.plugin}|${g.rule}`;
            return (
              <div className="group-row" key={key}>
                <button className="group-head" aria-expanded={expanded === key} onClick={() => (setExpanded(expanded === key ? "" : key), setPicked(new Set()))}>
                  <Icon name="chevron" />
                  <Badge severity={g.severity} />
                  <span className="grow">
                    <strong>{g.title}</strong>
                    <small>{g.rule} · {nameOf(g.plugin)}</small>
                  </span>
                  <span className="muted small nowrap">{num(g.n)}{" "}{t("vị trí")}{g.targets > 1 ? " " + t("· {0} tài sản", g.targets) : ""}</span>
                </button>
                {expanded === key && <Instances filters={{ ...filters, severity: g.severity, rule: g.rule, plugin: g.plugin }} version={version} {...rows} />}
              </div>
            );
          })
        ) : (
          <Rows items={data as Finding[]} {...rows} />
        )}
        {total > 50 && (
          <div className="pager">
            <span className="muted small">{num(total)} {grouped ? t("loại lỗi") : t("phát hiện")}</span>
            <button disabled={page === 0} onClick={() => (setPage(page - 1), setExpanded(""))}>{t("Trước")}</button>
            <span>{page + 1}/{Math.ceil(total / 50)}</span>
            <button disabled={(page + 1) * 50 >= total} onClick={() => (setPage(page + 1), setExpanded(""))}>{t("Sau")}</button>
          </div>
        )}
      </section>
      {detail && <Detail finding={detail} me={me} close={() => setDetail(undefined)} change={change} ruled={() => (setDetail(undefined), setPicked(new Set()), setVersion((v) => v + 1))} />}
    </>
  );
}

export function Findings({ me, initial }: { me: Me; initial: Filters }) {
  return (
    <Page title={t("Phát hiện")} sub={t("Lỗi tìm được trên mọi tài sản, gom theo loại để sửa một lần")}>
      <FindingsView me={me} initial={initial} />
    </Page>
  );
}
