// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState, type FormEvent } from "react";
import { call, useData, type Finding, type Me, type Severity, type Target } from "./api";
import { Code } from "./findings";
import { nameOf } from "./tools";
import { ago, Badge, Empty, ErrorNote, Icon, num, SeverityCounts, useAction } from "./ui";

type Pull = Record<Severity, number> & { pr: number; sha: string; title: string; base: string; updated_at: string; total: number; active: number; failed: number };
type PullFinding = Pick<Finding, "id" | "plugin" | "rule" | "severity" | "title" | "location" | "line" | "url" | "snippet" | "snippet_start">;

const pullURL = (t: Target, pr: number) =>
  `${t.value}/${t.provider === "gitlab" ? "-/merge_requests" : t.provider === "gitea" ? "pulls" : "pull"}/${pr}`;

function PullFindings({ target, pull }: { target: Target; pull: Pull }) {
  const { data, error } = useData<PullFinding[]>(`/targets/${target.id}/pulls/${pull.pr}?v=${pull.total}-${pull.active}`);
  const [shown, setShown] = useState(0);
  if (!data) return <p className="muted small pad">{error || t("Đang tải…")}</p>;
  return (
    <div className="expanded">
      <p className="small pad"><a href={pullURL(target, pull.pr)} target="_blank" rel="noreferrer noopener">{t("Mở pull request ↗")}</a></p>
      {pull.total > data.length && <p className="muted small">{t("Đang hiện")}{" "}{data.length}/{num(pull.total)}{" "}{t("lỗi, nghiêm trọng trước.")}</p>}
      {data.map((f) => (
        <div key={f.id} className="pr-finding">
          <button className="linklike" aria-expanded={shown === f.id} onClick={() => setShown(shown === f.id ? 0 : f.id)}>
            <Badge severity={f.severity} /> {f.title}
          </button>
          <div className="muted small">{f.location}{f.line ? `:${f.line}` : ""} · {f.rule} · {nameOf(f.plugin)}</div>
          {shown === f.id && <Code finding={f} />}
        </div>
      ))}
    </div>
  );
}

/** Pull request đã quét: mọi lỗi trong mã tại commit của nó. */
export function Pulls({ target, me }: { target: Target; me: Me }) {
  const { data, error, reload } = useData<Pull[]>(`/targets/${target.id}/pulls`, 3000);
  const [number, setNumber] = useState("");
  const [expanded, setExpanded] = useState(0);
  const action = useAction();
  const scan = (e: FormEvent) => {
    e.preventDefault();
    action.run(async () => {
      await call(`/targets/${target.id}/pulls`, { pr: Number(number) });
      setNumber("");
      reload();
    });
  };
  return (
    <>
      {me.role !== "viewer" && (
        <form className="toolbar" onSubmit={scan}>
          <input type="number" min={1} required value={number} onChange={(e) => setNumber(e.target.value)} placeholder={t("Số PR / MR")} aria-label={t("Số pull request")} />
          <button className="primary" disabled={action.busy}>{action.busy ? t("Đang hỏi…") : t("Quét")}</button>
        </form>
      )}
      <ErrorNote text={error || action.error} />
      <section className="card flush">
        {!data ? <Empty>{t("Đang tải…")}</Empty> : data.length === 0 ? (
          <Empty title={t("Chưa quét pull request nào")}>{t("Nhập số ở trên, hoặc cài webhook trong Cấu hình quét để tự quét.")}</Empty>
        ) : data.map((p) => (
          <div className="group-row" key={p.pr}>
            <button className="group-head" aria-expanded={expanded === p.pr} onClick={() => setExpanded(expanded === p.pr ? 0 : p.pr)}>
              <Icon name="chevron" />
              <span className="grow">
                <strong>#{p.pr} {p.title}</strong>
                <small>{p.sha.slice(0, 8)}{p.base && ` → ${p.base}`} · {ago(p.updated_at)}</small>
              </span>
              <SeverityCounts counts={p} />
              {p.active > 0 ? <span className="badge st-running">{t("Đang quét")}</span>
                : p.failed > 0 ? <span className="badge st-warn">{t("Chưa trọn vẹn")}</span>
                : p.total === 0 ? <span className="badge st-done">{t("Không có lỗi")}</span>
                : <span className="badge st-failed">{num(p.total)}{" "}{t("lỗi")}</span>}
            </button>
            {expanded === p.pr && <PullFindings target={target} pull={p} />}
          </div>
        ))}
      </section>
    </>
  );
}
