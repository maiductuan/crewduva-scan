// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState } from "react";
import { call, useData, type Me, type Task } from "./api";
import { nameOf, ToolIcon } from "./tools";
import { Dialog, Empty, ErrorNote, Icon, num, Page, Status, useAction, when } from "./ui";

const duration = (s: number) => (s < 60 ? t("{0} giây", s.toFixed(s < 10 ? 1 : 0)) : t("{0} phút {1} giây", Math.floor(s / 60), Math.round(s % 60)));

export type Run = { key: string; targetId: number; target: string; at: string; tasks: Task[] };

// Các công cụ được xếp cùng một lệnh có cùng thời điểm tạo: đó là một lượt quét.
export function runsOf(tasks: Task[]): Run[] {
  const runs = new Map<string, Run>();
  for (const task of tasks) {
    const key = `${task.target_id}|${task.created_at}`;
    const run = runs.get(key) ?? { key, targetId: task.target_id, target: task.target, at: task.created_at, tasks: [] };
    run.tasks.push(task);
    runs.set(key, run);
  }
  return [...runs.values()];
}

const skipped = (task: Task) => task.status === "done" && !!task.error && /^(Bỏ qua|Skipped)/.test(task.error);

function Summary({ run }: { run: Run }) {
  const left = run.tasks.filter((task) => task.status === "queued" || task.status === "running").length;
  const failed = run.tasks.filter((task) => task.status === "failed").length;
  const partial = run.tasks.filter((task) => task.status === "done" && task.error && !skipped(task)).length;
  if (left) return <span className="badge st-running">{run.tasks.some((task) => task.status === "running") ? t("Đang quét") : t("Đang chờ")} {run.tasks.length - left}/{run.tasks.length}</span>;
  if (failed) return <span className="badge st-failed">{failed}{" "}{t("công cụ lỗi")}</span>;
  if (partial) return <span className="badge st-warn">{t("Chưa trọn vẹn")}</span>;
  if (run.tasks.every((task) => task.status === "canceled")) return <Status value="canceled" />;
  return <Status value="done" />;
}

export function RunList({ runs, me, reload, hideTarget }: { runs: Run[]; me: Me; reload: () => void; hideTarget?: boolean }) {
  const [expanded, setExpanded] = useState("");
  const action = useAction();
  return (
    <>
      <ErrorNote text={action.error} />
      {runs.map((run) => {
        const ran = run.tasks.filter((task) => !skipped(task));
        const skip = run.tasks.length - ran.length;
        return (
          <div className="group-row" key={run.key}>
            <button className="group-head" aria-expanded={expanded === run.key} onClick={() => setExpanded(expanded === run.key ? "" : run.key)}>
              <Icon name="chevron" />
              <span className="grow">
                <strong>{hideTarget ? when(run.at) : run.target}{run.tasks[0].pr > 0 && ` · PR #${run.tasks[0].pr}`}</strong>
                <small>{!hideTarget && `${when(run.at)} · `}{ran.length}{" "}{t("công cụ")}{skip > 0 && t(", bỏ qua {0} không hợp ngôn ngữ", skip)}</small>
              </span>
              <span className="icons">{ran.slice(0, 6).map((task) => <ToolIcon key={task.id} id={task.plugin} small />)}</span>
              <span className="muted small nowrap found">{num(run.tasks.reduce((sum, task) => sum + (task.found ?? 0), 0))}{" "}{t("phát hiện")}</span>
              <Summary run={run} />
            </button>
            {expanded === run.key && (
              <div className="expanded">
                <table className="instances">
                  <tbody>
                    {run.tasks.map((task) => (
                      <tr key={task.id}>
                        <td>
                          {nameOf(task.plugin)}
                          {task.error && <div className={`small pre-line ${task.status === "done" ? "muted" : "error"}`}>{task.error}</div>}
                          {task.status === "running" && <progress max={100} value={task.progress ?? undefined} aria-label={t("Tiến độ quét")} />}
                        </td>
                        <td>{skipped(task) ? <span className="badge">{t("Bỏ qua")}</span> : task.status === "done" && task.error ? <span className="badge st-warn">{t("Chưa trọn vẹn")}</span> : <Status value={task.status} />}</td>
                        <td className="num">{task.found ?? "–"}</td>
                        <td className="num muted">{task.seconds != null && task.origin === "scan" ? duration(task.seconds) : "–"}</td>
                        <td className="num">
                          {me.role !== "viewer" && (task.status === "queued" || task.status === "running") && (
                            <button disabled={action.busy || task.canceling} onClick={() => action.run(async () => { await call(`/tasks/${task.id}/cancel`, {}); reload(); })}>{task.canceling ? t("Đang hủy") : t("Hủy")}</button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        );
      })}
    </>
  );
}

function ImportDialog({ close, done }: { close: () => void; done: () => void }) {
  const [name, setName] = useState("");
  const [tool, setTool] = useState("");
  const action = useAction();
  const upload = (file: File) =>
    action.run(async () => {
      let sarif: unknown;
      try {
        sarif = JSON.parse(await file.text());
      } catch {
        throw new Error(t("File không phải JSON"));
      }
      await call("/import", { target: name, tool, sarif });
      done();
      close();
    });
  return (
    <Dialog title={t("Nhập báo cáo SARIF")} onClose={close}>
      <p className="muted small">{t("Dành cho kết quả quét bạn đã chạy ở nơi khác, ví dụ trong CI.")}</p>
      <label>{t("Tên tài sản")}<input value={name} onChange={(e) => setName(e.target.value)} placeholder="du-an-cua-toi" /></label>
      <label>{t("Công cụ đã tạo báo cáo")}<input value={tool} onChange={(e) => setTool(e.target.value)} placeholder="trivy" /></label>
      <label>{t("File .sarif")}<input type="file" accept=".sarif,.json" disabled={action.busy || !name || !tool}
        onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) upload(f); }} /></label>
      <ErrorNote text={action.error} />
    </Dialog>
  );
}

export function Runs({ me }: { me: Me }) {
  const tasks = useData<Task[]>("/tasks", 2000);
  const [importing, setImporting] = useState(false);
  return (
    <Page title={t("Lượt quét")} sub={t("Mỗi dòng là một lần chạy, mở ra để xem từng công cụ")}
      actions={me.role !== "viewer" && <button onClick={() => setImporting(true)}><Icon name="upload" />{t("Nhập báo cáo")}</button>}>
      <ErrorNote text={tasks.error} />
      <section className="card flush">
        {!tasks.data ? <Empty>{t("Đang tải…")}</Empty> : tasks.data.length === 0 ? (
          <Empty title={t("Chưa có lượt quét nào")}>{t("Mở một")}{" "}<a href="#/assets">{t("tài sản")}</a>{" "}{t("và bấm Quét ngay.")}</Empty>
        ) : <RunList runs={runsOf(tasks.data)} me={me} reload={tasks.reload} />}
      </section>
      {importing && <ImportDialog close={() => setImporting(false)} done={tasks.reload} />}
    </Page>
  );
}
