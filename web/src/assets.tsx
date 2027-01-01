// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState, type FormEvent } from "react";
import { call, languages, useData, type Me, type Plugin, type Target, type Task } from "./api";
import { FindingsView } from "./findings";
import { IgnoreList } from "./ignores";
import { Pulls } from "./pulls";
import { go } from "./router";
import { RunList, runsOf } from "./runs";
import { defaultsFor, ScanConfig, scheduleName } from "./scan";
import { ago, Dialog, Empty, ErrorNote, Icon, num, Page, SeverityBar, SeverityCounts, useAction } from "./ui";
import { entriesOf, zip, type Entry } from "./zip";

export const kindName = { source: t("Mã tải lên"), git: t("Kho git"), image: t("Image"), domain: t("Tên miền"), url: t("Website") };
export const kindIcon = { source: "upload", git: "git", image: "box", domain: "globe", url: "link" };
const shortName = (asset: Target) => asset.name.replace(/^github\.com\//, "");

const addKinds = [
  ["git", t("Kho git"), "GitHub, GitLab, Gitea", "https://github.com/congty/du-an"],
  ["source", t("Tải mã lên"), t("Thư mục hoặc .zip"), ""],
  ["image", t("Container image"), t("Từ registry công khai"), "nginx:1.29"],
  ["url", t("Website"), t("Quét ứng dụng đang chạy"), "https://app.congty.vn"],
  ["domain", t("Tên miền"), t("Dò tên miền con"), "congty.vn"],
] as const;

function AddAsset({ close }: { close: () => void }) {
  const [kind, setKind] = useState<Target["kind"]>("git");
  const [file, setFile] = useState<File>();
  const [folder, setFolder] = useState(true);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [name, setName] = useState("");
  const action = useAction();
  const [, label, , hint] = addKinds.find((k) => k[0] === kind)!;
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    action.run(async () => {
      const { id } = kind === "source"
        ? await call<{ id: number }>(`/targets/source?name=${encodeURIComponent(name)}`, folder ? await zip(entries) : file)
        : await call<{ id: number }>("/targets", kind === "git" ? { kind, value: f.value, ref: f.ref, token: f.token } : { kind, value: f.value });
      go(`/assets/${id}/config`);
    });
  };
  return (
    <Dialog title={t("Thêm tài sản")} onClose={close}>
      <div className="kinds" role="radiogroup" aria-label={t("Loại tài sản")}>
        {addKinds.map(([k, name, about]) => (
          <button key={k} type="button" role="radio" aria-checked={kind === k} onClick={() => (setKind(k), setEntries([]))}>
            <Icon name={kindIcon[k]} /><strong>{name}</strong><small>{about}</small>
          </button>
        ))}
      </div>
      <form className="form" onSubmit={submit} key={kind}>
        {kind === "source" ? (
          <>
            <div className="segmented" role="group" aria-label={t("Nguồn mã")}>
              <button type="button" className={folder ? "on" : ""} aria-pressed={folder} onClick={() => (setFolder(true), setEntries([]))}>{t("Thư mục")}</button>
              <button type="button" className={folder ? "" : "on"} aria-pressed={!folder} onClick={() => (setFolder(false), setEntries([]))}>{t("File .zip")}</button>
            </div>
            {folder ? (
              <label key="folder">{t("Thư mục mã nguồn")}<input type="file" required ref={(el) => el?.setAttribute("webkitdirectory", "")} onChange={(e) => {
                  const files = e.target.files ?? [];
                  setEntries(entriesOf(files));
                  const root = files[0]?.webkitRelativePath.split("/")[0];
                  // Tên thư mục trên macOS ở dạng tách dấu và có thể chứa ký tự máy chủ không nhận.
                  if (root && !name) setName(root.normalize("NFC").replace(/[^\p{L}\p{N} ._/:@-]/gu, "-").slice(0, 120));
                }} />
                <small>{entries.length > 0 ? t("{0} file sẽ được tải lên.", num(entries.length)) + " " : ""}{t("Bỏ qua .git, node_modules, môi trường ảo và bộ nhớ đệm build như .next, .turbo.")}</small>
              </label>
            ) : (
              <label key="zip">{t("File .zip, tối đa 100 MB")}<input type="file" accept=".zip" required onChange={(e) => setFile(e.target.files?.[0])} /></label>
            )}
            <label>{t("Tên tài sản")}<input name="name" required value={name} onChange={(e) => setName(e.target.value)} placeholder="api-thanh-toan" /></label>
          </>
        ) : (
          <label>{kind === "git" ? t("Địa chỉ kho") : kind === "image" ? t("Tên image") : t("Địa chỉ {0}", label.toLowerCase())}<input name="value" required placeholder={hint} /></label>
        )}
        {kind === "git" && (
          <details>
            <summary>{t("Kho riêng hoặc nhánh khác")}</summary>
            <label>{t("Nhánh")}<input name="ref" placeholder={t("Để trống là nhánh mặc định")} /></label>
            <label>{t("Khóa chỉ đọc")}<input name="token" type="password" autoComplete="off" /></label>
          </details>
        )}
        {(kind === "url" || kind === "domain") && <p className="muted small">{t("Bạn sẽ cần chứng minh quyền sở hữu bằng một bản ghi DNS trước khi quét chủ động.")}</p>}
        <ErrorNote text={action.error} />
        <button className="primary" disabled={action.busy}>{action.busy ? t("Đang thêm…") : t("Thêm và cấu hình quét")}</button>
      </form>
    </Dialog>
  );
}

const auto = (asset: Target) => {
  if (!asset.scannable) return t("Chỉ nhập báo cáo");
  if (asset.plugins.length === 0) return t("Chưa cấu hình");
  if (!asset.enabled) return t("Tự động: tắt");
  if (asset.every_hours) return scheduleName(asset.every_hours);
  return asset.has_hook ? t("Theo trigger") : t("Chạy tay");
};

export function Assets({ me }: { me: Me }) {
  const { data, error } = useData<Target[]>("/targets", 5000);
  const [adding, setAdding] = useState(false);
  const [q, setQ] = useState("");
  const add = me.role !== "viewer" && <button className="primary" onClick={() => setAdding(true)}><Icon name="plus" />{t("Thêm tài sản")}</button>;
  const shown = data?.filter((asset) => asset.name.toLowerCase().includes(q.toLowerCase()));
  const risk = (asset: Target) => asset.critical * 1e9 + asset.high * 1e6 + asset.medium * 1e3 + asset.low;
  return (
    <Page title={t("Tài sản")} sub={t("Mã nguồn, image và website bạn đang theo dõi")} actions={add}>
      <ErrorNote text={error} />
      {data && data.length > 6 && <div className="toolbar"><input type="search" placeholder={t("Tìm tài sản")} value={q} onChange={(e) => setQ(e.target.value)} aria-label={t("Tìm tài sản")} /></div>}
      {data?.length === 0 ? (
        <section className="card"><Empty title={t("Chưa có tài sản nào")}>{t("Thêm một kho git hoặc tải mã lên để bắt đầu quét.")}{" "}{add}</Empty></section>
      ) : (
        <div className="asset-list">
          {shown?.slice().sort((a, b) => risk(b) - risk(a)).map((asset) => (
            <a key={asset.id} className="card asset" href={`#/assets/${asset.id}`}>
              <span className="asset-kind"><Icon name={kindIcon[asset.kind]} /></span>
              <span className="grow">
                <strong>{shortName(asset)}</strong>
                <small>{kindName[asset.kind]}{asset.ref && ` @ ${asset.ref}`} · {auto(asset)} · {asset.active > 0 ? t("đang quét") : asset.last_scan ? t("quét {0}", ago(asset.last_scan)) : t("chưa quét")}</small>
              </span>
              <span className="asset-risk">
                <SeverityCounts counts={asset} />
                <SeverityBar counts={asset} />
              </span>
              <span className="asset-total"><strong>{num(asset.open)}</strong><small>{t("đang mở")}</small></span>
            </a>
          ))}
        </div>
      )}
      {adding && <AddAsset close={() => setAdding(false)} />}
    </Page>
  );
}

function Verify({ target: asset, reload }: { target: Target; reload: () => void }) {
  const action = useAction();
  return (
    <section className="card warn">
      <h2>{t("Xác minh quyền sở hữu để quét chủ động")}</h2>
      <p className="small">{t("Tạo bản ghi DNS loại TXT rồi bấm Kiểm tra.")}</p>
      <dl>
        <dt>{t("Tên")}</dt><dd><code>_crewduva.{asset.value.replace(/^https?:\/\//, "").split(/[/:]/)[0]}</code></dd>
        <dt>{t("Giá trị")}</dt><dd><code>{asset.token}</code></dd>
      </dl>
      <ErrorNote text={action.error} />
      <button disabled={action.busy} onClick={() => action.run(async () => { await call(`/targets/${asset.id}/verify`, {}, "POST"); reload(); })}>{t("Kiểm tra")}</button>
    </section>
  );
}

const tabs = [["", t("Phát hiện")], ["pulls", t("Pull request")], ["runs", t("Lượt quét")], ["config", t("Cấu hình quét")]] as const;

export function Asset({ me, id, tab }: { me: Me; id: number; tab: string }) {
  const targets = useData<Target[]>("/targets", 4000);
  const plugins = useData<Plugin[]>("/plugins");
  const tasks = useData<Task[]>("/tasks", 2000);
  const action = useAction();
  const asset = targets.data?.find((x) => x.id === id);
  if (!targets.data) return <ErrorNote text={targets.error} />;
  if (!asset) return <Page title={t("Không tìm thấy tài sản")} back={["#/assets", t("Tài sản")]}><span /></Page>;

  const runs = runsOf(tasks.data?.filter((x) => x.target_id === id) ?? []);
  const running = tasks.data?.filter((x) => x.target_id === id && x.pr === 0 && (x.status === "queued" || x.status === "running")) ?? [];
  const found = languages(asset.exts ?? []);
  // Chưa cấu hình thì lần quét đầu dùng bộ công cụ mặc định và lưu luôn.
  const scan = () =>
    action.run(async () => {
      if (asset.plugins.length === 0) {
        const ids = defaultsFor(plugins.data ?? [], asset);
        if (ids.length === 0) return go(`/assets/${id}/config`);
        await call(`/targets/${id}/config`, { plugins: ids, everyHours: 0, enabled: true }, "PUT");
      }
      await call(`/targets/${id}/scan`, {});
      tasks.reload();
      targets.reload();
    });
  const canScan = asset.scannable && me.role !== "viewer";

  return (
    <Page back={["#/assets", t("Tài sản")]} title={shortName(asset)}
      sub={<>{kindName[asset.kind]}{asset.ref && ` @ ${asset.ref}`}{found.length > 0 && ` · ${found.join(", ")}`} · {asset.last_scan ? t("quét {0}", ago(asset.last_scan)) : t("chưa quét")}{asset.verified && " " + t("· đã xác minh")}</>}
      actions={canScan && <button className="primary" disabled={action.busy || running.length > 0 || !plugins.data} onClick={scan}><Icon name="play" />{running.length > 0 ? t("Đang quét…") : t("Quét ngay")}</button>}>
      <ErrorNote text={action.error} />
      {running.length > 0 && (
        <div className="bulk" role="status">
          <progress aria-label={t("Đang quét")} />
          <span>{t("Còn")}{" "}{running.length}{" "}{t("công cụ đang chạy hoặc chờ.")}</span>
          <a href={`#/assets/${id}/runs`}>{t("Xem tiến độ")}</a>
        </div>
      )}
      {(asset.kind === "url" || asset.kind === "domain") && !asset.verified && me.role !== "viewer" && <Verify target={asset} reload={targets.reload} />}
      {!asset.scannable && <p className="note">{t("Tài sản này chỉ có báo cáo nhập vào, Crewduva Scan không tự quét được. Tải mã nguồn lên thành tài sản mới để quét.")}</p>}
      <nav className="tabs" aria-label={t("Phần của tài sản")}>
        {tabs.filter(([k]) => (k !== "config" || asset.scannable) && (k !== "pulls" || asset.kind === "git")).map(([k, label]) => (
          <a key={k} href={`#/assets/${id}${k && `/${k}`}`} aria-current={tab === k ? "page" : undefined}>{label}{k === "" && <span className="pill">{num(asset.open)}</span>}</a>
        ))}
      </nav>
      {tab === "config" && plugins.data ? (
        <>
          <ScanConfig target={asset} plugins={plugins.data} me={me} reload={targets.reload} />
          <IgnoreList me={me} targetId={id} />
        </>
      )
        : tab === "pulls" && asset.kind === "git" ? <Pulls target={asset} me={me} />
        : tab === "runs" ? (
          <section className="card flush">
            {runs.length === 0 ? <Empty title={t("Chưa có lượt quét nào")}>{t("Bấm Quét ngay để chạy.")}</Empty> : <RunList runs={runs} me={me} reload={tasks.reload} hideTarget />}
          </section>
        ) : <FindingsView key={`${id}-${running.length === 0}`} me={me} initial={{ target: String(id) }} />}
      {me.role === "admin" && tab === "config" && (
        <section className="card danger">
          <h2>{t("Xóa tài sản")}</h2>
          <p className="muted small">{t("Xóa cả lượt quét và phát hiện của tài sản này, không khôi phục được.")}</p>
          <button disabled={action.busy} onClick={() => confirm(t("Xóa {0} cùng mọi lượt quét và phát hiện của nó?", asset.name)) && action.run(async () => { await call(`/targets/${id}`, undefined, "DELETE"); go("/assets"); })}>{t("Xóa tài sản")}</button>
        </section>
      )}
    </Page>
  );
}
