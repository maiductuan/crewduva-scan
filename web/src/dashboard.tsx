// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState, type ReactNode } from "react";
import { severities, severityName, useData, type Levels, type Me, type Overview, type Plugin, type Severity, type Target, type Task } from "./api";
import { kindIcon } from "./assets";
import { instants, Period } from "./period";
import { go } from "./router";
import { RunList, runsOf } from "./runs";
import { nameOf } from "./tools";
import { Badge, Empty, ErrorNote, Icon, num, Page, SeverityCounts } from "./ui";

function Chart({ series }: { series: Overview["series"] }) {
  const [hover, setHover] = useState<number>();
  const days = [...new Set(series.map((r) => r.day))].map((day) => {
    const counts: Record<string, number> = Object.fromEntries(series.filter((r) => r.day === day && r.severity).map((r) => [r.severity as string, r.n]));
    return { day, counts, total: Object.values(counts).reduce((a, b) => a + b, 0) };
  });
  const max = Math.max(4, ...days.map((d) => d.total));
  const top = Math.ceil(max / 4) * 4;
  const W = 900, H = 240, left = 36, bottom = 22;
  const slot = (W - left) / days.length;
  const bar = Math.min(44, slot * 0.62);
  const y = (n: number) => (H - bottom) * (1 - n / top) + 4;
  const shown = hover === undefined ? undefined : days[hover];
  const label = (d: string) => d.slice(8) + "/" + d.slice(5, 7);

  return (
    <div>
      <div className="legend">
        {severities.map((s) => (
          <span key={s}><i className={`dot sev-${s}`} />{severityName[s]}</span>
        ))}
        <span className="readout">
          {shown ? `${label(shown.day)}: ${severities.filter((s) => shown.counts[s]).map((s) => `${shown.counts[s]} ${severityName[s].toLowerCase()}`).join(", ") || t("không có")}` : t("Rê chuột để xem từng ngày")}
        </span>
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} className="chart" role="img" aria-label={t("Phát hiện mới theo ngày và mức độ")} onMouseLeave={() => setHover(undefined)}>
        {[0, 1, 2, 3, 4].map((i) => (
          <g key={i}>
            <line x1={left} x2={W} y1={y((top / 4) * i)} y2={y((top / 4) * i)} className="gridline" />
            <text x={left - 6} y={y((top / 4) * i) + 4} textAnchor="end">{(top / 4) * i}</text>
          </g>
        ))}
        {days.map((d, i) => {
          let base = 0;
          const x = left + i * slot + (slot - bar) / 2;
          return (
            <g key={d.day} onMouseEnter={() => setHover(i)}>
              <rect x={left + i * slot} y={0} width={slot} height={H - bottom} className={hover === i ? "hit on" : "hit"} />
              {[...severities].reverse().map((s) => {
                const n = d.counts[s] ?? 0;
                if (!n) return null;
                const from = y(base), to = y((base += n));
                return <rect key={s} x={x} y={to} width={bar} height={Math.max(1, from - to - 1)} rx={2} className={`sev-${s}`} />;
              })}
              {(days.length <= 10 || i % Math.ceil(days.length / 10) === 0) && (
                <text x={left + i * slot + slot / 2} y={H - 6} textAnchor="middle">{label(d.day)}</text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

const categoryName: Record<string, string> = { sca: t("Thư viện"), sast: t("Mã nguồn"), secrets: t("Khóa bí mật"), config: t("Cấu hình"), dast: t("Web đang chạy"), recon: t("Khảo sát") };
/** Cột xếp chồng theo mức độ, mỗi công cụ một cột. */
function Columns({ rows }: { rows: Overview["plugins"] }) {
  const max = Math.max(4, ...rows.map((r) => r.n));
  const step = 10 ** Math.floor(Math.log10(max / 4));
  const tick = Math.ceil(max / 4 / step) * step;
  const top = tick * 4;
  return (
    <div className="columns">
      <div className="axis" aria-hidden="true">{[4, 3, 2, 1, 0].map((i) => <span key={i}>{num(tick * i)}</span>)}</div>
      <div className="plot">
        {rows.slice(0, 8).map((r) => (
          <a key={r.plugin} href={`#/findings?plugin=${encodeURIComponent(r.plugin)}`} title={`${nameOf(r.plugin)}: ${severities.filter((s) => r[s]).map((s) => `${r[s]} ${severityName[s].toLowerCase()}`).join(", ")}`}>
            <span className="column">
              <span style={{ height: `${(r.n / top) * 100}%` }}>
                {severities.map((s) => (r[s] ? <i key={s} className={`sev-${s}`} style={{ flexGrow: r[s] }} /> : null))}
              </span>
            </span>
            <small>{nameOf(r.plugin)}</small>
          </a>
        ))}
      </div>
    </div>
  );
}

/** Thanh ngang xếp chồng theo mức độ; dài ngắn theo hàng lớn nhất. */
function Bars({ rows }: { rows: { key: string; label: ReactNode; href?: string; counts: Levels }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.counts.n));
  return (
    <div className="bars">
      {rows.map((r) => (
        <a key={r.key} className="bar-row" href={r.href} title={severities.filter((s) => r.counts[s]).map((s) => `${r.counts[s]} ${severityName[s].toLowerCase()}`).join(", ")}>
          <span className="bar-label">{r.label}</span>
          <span className="bar-track">
            <span className="bar-fill" style={{ width: `${(r.counts.n / max) * 100}%` }}>
              {severities.map((s) => (r.counts[s] ? <i key={s} className={`sev-${s}`} style={{ flexGrow: r.counts[s] }} /> : null))}
            </span>
          </span>
          <strong>{num(r.counts.n)}</strong>
        </a>
      ))}
    </div>
  );
}

const Legend = () => (
  <div className="legend">
    {severities.map((s) => (
      <span key={s}><i className={`dot sev-${s}`} />{severityName[s]}</span>
    ))}
  </div>
);

type Group = { severity: Severity; plugin: string; rule: string; title: string; n: number };

export function Dashboard({ me, query }: { me: Me; query: URLSearchParams }) {
  const filters = { target: query.get("target") ?? "", category: query.get("category") ?? "", severity: query.get("severity") ?? "", from: query.get("from") ?? "", to: query.get("to") ?? "" };
  const search = (patch: Record<string, string> = {}) => new URLSearchParams(Object.entries({ ...filters, ...patch }).filter(([, v]) => v)).toString();
  const set = (patch: Partial<typeof filters>) => go(`/?${search(patch)}`);
  const filtered = search() !== "";
  const apiQuery = new URLSearchParams(Object.entries(instants(filters)).filter(([, v]) => v) as [string, string][]).toString();
  const [days, setDays] = useState(30);
  const { data, error } = useData<Overview>(`/overview?days=${days}&${apiQuery}`, 5000);
  const targets = useData<Target[]>("/targets", 5000);
  const top = useData<Group[]>(`/findings/groups?status=open&${apiQuery}`, 15000);
  const tasks = useData<Task[]>("/tasks", 3000);
  const plugins = useData<Plugin[]>("/plugins");
  if (!data || !targets.data) return <ErrorNote text={error || targets.error} />;
  const count: Partial<Record<Severity, number>> = Object.fromEntries(data.severity.map((s) => [s.severity, s.n]));
  const risky = targets.data.filter((t) => t.open > 0 && (!filters.target || String(t.id) === filters.target)).sort((a, b) => b.critical - a.critical || b.high - a.high || b.open - a.open).slice(0, 5);
  // Biểu đồ xu hướng chỉ có nghĩa khi phát hiện trải ra nhiều hơn một ngày.
  const trend = new Set(data.series.filter((r) => r.severity).map((r) => r.day)).size > 1 || days !== 30;

  if (targets.data.length === 0) {
    return (
      <Page title={t("Bắt đầu với Crewduva Scan")} sub={t("Ba bước để có kết quả đầu tiên")}>
        <ol className="steps">
          <li className="card"><strong>{t("1. Thêm tài sản")}</strong><p className="muted">{t("Kho git, file mã nguồn, image hoặc website của bạn.")}</p><a className="button primary" href="#/assets">{t("Thêm tài sản")}</a></li>
          <li className="card"><strong>{t("2. Quét ngay")}</strong><p className="muted">{t("Công cụ hợp với ngôn ngữ được chọn sẵn.")}</p></li>
          <li className="card"><strong>{t("3. Sửa theo mức độ")}</strong><p className="muted">{t("Phát hiện được gom theo loại lỗi, nghiêm trọng xếp trước.")}</p></li>
        </ol>
      </Page>
    );
  }

  const categoryOf = new Map(plugins.data?.map((p) => [p.id, p.category as string]));
  const categories = new Map<string, Levels>();
  for (const row of data.plugins) {
    const key = categoryOf.get(row.plugin) ?? "";
    const sum = categories.get(key) ?? { n: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    sum.n += row.n;
    for (const s of severities) sum[s] += row[s];
    categories.set(key, sum);
  }
  const shortName = (name: string) => name.replace(/^(github|gitlab)\.com\//, "");
  const findings = (patch: Record<string, string> = {}) => `#/findings?${search(patch)}`;
  const total = severities.reduce((sum, k) => sum + (count[k] ?? 0), 0);
  const runs = runsOf((tasks.data ?? []).filter((t) => !filters.target || String(t.target_id) === filters.target)).slice(0, 5);
  const serious = (count.critical ?? 0) + (count.high ?? 0);
  const stats = [
    { icon: "bug", label: t("Đang mở"), value: data.totals.open, note: filtered ? t("theo bộ lọc") : t("trên {0} tài sản", num(targets.data.length)), href: findings() },
    { icon: "alert", label: t("Nghiêm trọng và cao"), value: serious, note: t("{0} nghiêm trọng · {1} cao", num(count.critical ?? 0), num(count.high ?? 0)), href: findings() },
    { icon: "shield", label: t("Mã CVE khác nhau"), value: data.cves[0]?.total ?? 0, note: t("trong thư viện và image"), href: findings() },
    { icon: "key", label: t("Khóa bí mật bị lộ"), value: categories.get("secrets")?.n ?? 0, note: t("cần đổi khóa ngay"), href: findings({ category: "secrets" }) },
    { icon: "check", label: t("Đã khắc phục"), value: data.totals.fixed, note: data.totals.active ? t("{0} tác vụ đang chạy", data.totals.active) : t("không còn thấy khi quét lại"), href: "#/findings?status=fixed" },
  ];

  return (
    <Page title={t("Tổng quan")} sub={t("Kết quả quét của mọi tài sản")} actions={
      <div className="filterbar">
          <select value={filters.target} onChange={(e) => set({ target: e.target.value })} aria-label={t("Tài sản")}>
            <option value="">{t("Mọi tài sản")}</option>
            {targets.data.map((t) => <option key={t.id} value={t.id}>{shortName(t.name)}</option>)}
          </select>
          <select value={filters.category} onChange={(e) => set({ category: e.target.value })} aria-label={t("Loại lỗi")}>
            <option value="">{t("Mọi loại lỗi")}</option>
            {[...new Set(plugins.data?.map((p) => p.category as string))].map((c) => <option key={c} value={c}>{categoryName[c] ?? c}</option>)}
          </select>
          <select value={filters.severity} onChange={(e) => set({ severity: e.target.value })} aria-label={t("Mức độ")}>
            <option value="">{t("Mọi mức độ")}</option>
            {severities.map((s) => <option key={s} value={s}>{severityName[s]}</option>)}
          </select>
          <Period from={filters.from} to={filters.to} onChange={set} />
          {filtered && <button className="link" onClick={() => go("/")}>{t("Xóa lọc")}</button>}
        </div>
    }>
      <ErrorNote text={error} />
      <div className="stats">
        {stats.map((t) => (
          <a key={t.label} className="card stat" href={t.href}>
            <span><Icon name={t.icon} />{t.label}</span>
            <strong>{num(t.value)}</strong>
            <small>{t.note}</small>
          </a>
        ))}
      </div>
      <section className="card overview">
        <div className="breakdown">
          <h2>{t("Theo mức độ")}</h2>
          {severities.map((s) => {
            const n = count[s] ?? 0;
            return (
              <button key={s} className={`meter sev-${s}`} aria-pressed={filters.severity === s} onClick={() => set({ severity: filters.severity === s ? "" : s })}>
                <span>{severityName[s]}</span>
                <strong>{num(n)}</strong>
                <i aria-hidden="true"><b style={{ width: `${total ? (n / total) * 100 : 0}%` }} /></i>
              </button>
            );
          })}
        </div>
        <div className="by-tool">
          <header className="card-head"><h2>{t("Theo công cụ")}</h2><Legend /></header>
          {data.plugins.length === 0 ? <Empty>{t("Không có phát hiện nào.")}</Empty> : <Columns rows={data.plugins} />}
        </div>
      </section>
      <div className="two">
        <section className="card">
          <div className="card-head"><h2>{t("Theo loại lỗi")}</h2></div>
          {categories.size === 0 ? <Empty>{t("Không có phát hiện nào.")}</Empty> : (
            <Bars rows={[...categories].sort((a, b) => b[1].n - a[1].n).map(([key, counts]) => ({ key, label: categoryName[key] ?? t("Khác"), href: key ? `#/?${search({ category: key })}` : undefined, counts }))} />
          )}
        </section>
        <section className="card">
          <div className="card-head"><h2>{t("Nơi nghiêm trọng nhất")}</h2><small>{t("File hoặc image")}</small></div>
          <Bars rows={data.files.map((f) => ({ key: `${f.target_id}/${f.location}`, href: `#/assets/${f.target_id}`, counts: f,
            label: <><b title={f.location}>{f.location.split("/").slice(-2).join("/")}</b><small>{shortName(f.target)}</small></> }))} />
        </section>
      </div>
      <section className="card flush">
        <header className="card-head"><h2>{t("CVE đáng lo nhất")}</h2><small>{t("Xếp theo mức độ, rồi số tài sản và số file dính")}</small></header>
        {data.cves.length === 0 ? <Empty>{t("Chưa phát hiện CVE nào trong thư viện.")}</Empty> : (
          <div className="table-wrap">
            <table className="cve">
              <thead><tr><th>{t("Mã")}</th><th>{t("Mức độ")}</th><th>{t("Mô tả")}</th><th>{t("Tài sản")}</th><th>{t("File")}</th></tr></thead>
              <tbody>
                {data.cves.map((c) => (
                  <tr key={c.rule}>
                    <td className="nowrap"><a href={findings({ severity: c.severity, rule: c.rule })}>{c.rule}</a></td>
                    <td><Badge severity={c.severity} /></td>
                    <td><span className="clamp" title={c.title}>{c.title.replace(`${c.rule}: `, "")}</span></td>
                    <td>{num(c.targets)}</td>
                    <td>{num(c.places)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <div className="two">
        <section className="card flush">
          <header className="card-head"><h2>{t("Tài sản rủi ro nhất")}</h2><a href="#/assets">{t("Tất cả")}</a></header>
          {risky.length === 0 ? <Empty>{t("Chưa có phát hiện nào đang mở.")}</Empty> : risky.map((t) => (
            <a key={t.id} className="line" href={`#/assets/${t.id}`}>
              <Icon name={kindIcon[t.kind]} />
              <span className="grow"><strong>{shortName(t.name)}</strong><SeverityCounts counts={t} /></span>
              <Icon name="chevron" />
            </a>
          ))}
        </section>
      </div>
      <section className="card flush">
        <header className="card-head"><h2>{t("Cần sửa trước")}</h2><a href="#/findings">{t("Tất cả")}</a></header>
        {top.data?.length === 0 ? <Empty>{t("Không có gì cần sửa.")}</Empty> : top.data?.slice(0, 5).map((g) => (
          <a key={`${g.severity}${g.plugin}${g.rule}`} className="line" href={findings({ severity: g.severity, plugin: g.plugin, rule: g.rule })}>
            <Badge severity={g.severity} />
            <span className="grow"><strong className="clamp">{g.title}</strong><small>{num(g.n)}{" "}{t("vị trí ·")}{" "}{nameOf(g.plugin)}</small></span>
            <Icon name="chevron" />
          </a>
        ))}
      </section>
      <section className="card flush">
        <header className="card-head"><h2>{t("Lượt quét gần đây")}</h2><a href="#/runs">{t("Tất cả")}</a></header>
        {tasks.data?.length === 0 ? <Empty>{t("Chưa quét lần nào. Mở một tài sản và bấm Quét ngay.")}</Empty> : <RunList runs={runs} me={me} reload={tasks.reload} />}
      </section>
      {trend && (
        <section className="card">
          <div className="card-head">
            <h2>{t("Phát hiện mới theo ngày")}</h2>
            <div className="segmented">
              {[7, 30, 90].map((d) => (
                <button key={d} className={d === days ? "on" : ""} onClick={() => setDays(d)}>{d}{" "}{t("ngày")}</button>
              ))}
            </div>
          </div>
          <Chart series={data.series} />
        </section>
      )}
    </Page>
  );
}
