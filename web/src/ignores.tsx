// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState, type FormEvent } from "react";
import { call, useData, type Finding, type Me } from "./api";
import { nameOf } from "./tools";
import { Empty, ErrorNote, num, useAction, when } from "./ui";

export type Ignore = { id: number; target_id: number | null; target: string; plugin: string; rule: string; path: string; reason: string; created_by: string; created_at: string; hidden: number };

/** Đặt quy tắc ẩn từ một phát hiện. Lựa chọn hẹp nhất được chọn sẵn. */
export function IgnoreForm({ finding: f, me, done, cancel }: { finding: Finding; me: Me; done: () => void; cancel: () => void }) {
  const isFile = f.location !== "" && !f.location.includes("://") && !f.location.includes(" ");
  // Dấu / ở đầu: đúng file này, không phải mọi file cùng tên.
  const file = `/${f.location}`;
  const dir = f.location.includes("/") ? `/${f.location.slice(0, f.location.lastIndexOf("/") + 1)}` : "";
  // Mã CVE và GHSA giống nhau giữa các công cụ, nên ẩn cho mọi công cụ.
  const plugin = /^(CVE|GHSA)-/i.test(f.rule) ? "" : f.plugin;
  const choices = [
    ...(isFile && f.rule ? [{ label: t("Lỗi này, chỉ trong file này"), plugin, rule: f.rule, path: file }] : []),
    ...(f.rule ? [{ label: t("Lỗi này ở mọi file"), plugin, rule: f.rule, path: "" }] : []),
    ...(isFile ? [{ label: t("Mọi lỗi trong file này"), plugin: "", rule: "", path: file }] : []),
    ...(isFile && dir ? [{ label: t("Mọi lỗi trong thư mục {0}", dir.slice(1)), plugin: "", rule: "", path: dir }] : []),
  ];
  const [choice, setChoice] = useState(0);
  const [everywhere, setEverywhere] = useState(false);
  const [reason, setReason] = useState("");
  const action = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const { plugin, rule, path } = choices[choice];
    action.run(async () => {
      await call("/ignores", { targetId: everywhere ? 0 : f.target_id, plugin, rule, path, reason });
      done();
    });
  };
  if (choices.length === 0) return <p className="muted small">{t("Phát hiện này không có mã lỗi hay file để đặt quy tắc. Hãy dùng Bỏ qua.")}</p>;
  return (
    <form className="form ignore-form" onSubmit={submit}>
      <fieldset>
        <legend>{t("Ẩn những gì")}</legend>
        {choices.map((c, i) => (
          <label key={c.label} className="choice"><input type="radio" name="what" checked={choice === i} onChange={() => setChoice(i)} />{c.label}</label>
        ))}
        <p className="muted small">{choices[choice].rule && <>{t("Mã lỗi")}{" "}<code>{choices[choice].rule}</code> </>}{choices[choice].path && <>{t("Đường dẫn")}{" "}<code>{choices[choice].path}</code></>}</p>
      </fieldset>
      {me.role === "admin" && (
        <label>{t("Áp dụng cho")}<select value={everywhere ? "all" : "one"} onChange={(e) => setEverywhere(e.target.value === "all")}>
            <option value="one">{t("Chỉ tài sản")}{" "}{f.target}</option>
            <option value="all">{t("Mọi tài sản của tổ chức")}</option>
          </select>
        </label>
      )}
      <label>{t("Lý do")}<input value={reason} onChange={(e) => setReason(e.target.value)} required minLength={5} maxLength={200} placeholder={t("Ví dụ: file mẫu, không chứa khóa thật")} /></label>
      <ErrorNote text={action.error} />
      <div className="row">
        <button className="primary" disabled={action.busy}>{t("Ẩn")}</button>
        <button type="button" onClick={cancel}>{t("Thôi")}</button>
      </div>
    </form>
  );
}

function AddPath({ targetId, done }: { targetId: number; done: () => void }) {
  const [path, setPath] = useState("");
  const [reason, setReason] = useState("");
  const action = useAction();
  return (
    <form className="row add-ignore" onSubmit={(e) => { e.preventDefault(); action.run(async () => { await call("/ignores", { targetId, path, reason }); setPath(""); setReason(""); done(); }); }}>
      <input value={path} onChange={(e) => setPath(e.target.value)} required placeholder={t("Đường dẫn, ví dụ **/test/**")} aria-label={t("Mẫu đường dẫn")} />
      <input value={reason} onChange={(e) => setReason(e.target.value)} required minLength={5} maxLength={200} placeholder={t("Lý do")} aria-label={t("Lý do")} />
      <button disabled={action.busy}>{t("Thêm")}</button>
      <ErrorNote text={action.error} />
    </form>
  );
}

/** Quy tắc đang áp dụng. Có targetId thì chỉ hiện quy tắc ảnh hưởng tài sản đó. */
export function IgnoreList({ me, targetId }: { me: Me; targetId?: number }) {
  const { data, error, reload } = useData<Ignore[]>("/ignores");
  const action = useAction();
  const shown = data?.filter((i) => targetId === undefined || i.target_id === null || i.target_id === targetId);
  const canRemove = (i: Ignore) => me.role === "admin" || (me.role !== "viewer" && i.target_id !== null);
  return (
    <section className="card">
      <h2>{t("Đang ẩn theo quy tắc")}</h2>
      <p className="muted small">{t("Phát hiện khớp quy tắc vẫn được lưu, chỉ không tính là đang mở. Gỡ quy tắc là hiện lại.")}</p>
      {targetId !== undefined && me.role !== "viewer" && (
        <>
          <AddPath targetId={targetId} done={reload} />
          <p className="muted small">{t("* khớp trong một thư mục, ** khớp qua nhiều cấp, dấu / ở cuối là cả thư mục.")}</p>
        </>
      )}
      <ErrorNote text={error || action.error} />
      {shown?.length === 0 ? <Empty>{t("Chưa có quy tắc nào.")}</Empty> : (
        <ul className="rules">
          {shown?.map((i) => (
            <li key={i.id}>
              <span className="grow">
                <span>{i.rule && <><code>{i.rule}</code>{i.plugin && " " + t("của {0}", nameOf(i.plugin))} </>}{i.path && <>{i.rule ? "trong " : t("Mọi lỗi trong") + " "}<code>{i.path}</code></>}{!i.path && " " + t("ở mọi file")}</span>
                <small>{i.reason} · {i.target_id === null ? t("mọi tài sản") : i.target} · {i.created_by}, {when(i.created_at)}</small>
              </span>
              <span className="muted small nowrap">{num(i.hidden)}{" "}{t("đang ẩn")}</span>
              {canRemove(i) && <button disabled={action.busy} onClick={() => action.run(async () => { await call(`/ignores/${i.id}`, undefined, "DELETE"); reload(); })}>{t("Gỡ")}</button>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
