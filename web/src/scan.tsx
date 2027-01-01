// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState } from "react";
import { accepts, call, categories, languages, reads, type Me, type Plugin, type Target } from "./api";
import { nameOf, ToolIcon } from "./tools";
import { ErrorNote, useAction } from "./ui";

export const schedules: [number, string][] = [[0, t("Không đặt lịch")], [6, t("Mỗi 6 giờ")], [24, t("Mỗi ngày")], [168, t("Mỗi tuần")]];
export const scheduleName = (hours: number) => schedules.find(([h]) => h === hours)?.[1] ?? t("Mỗi {0} giờ", hours);

export const usableFor = (plugins: Plugin[], t: Target) => plugins.filter((p) => accepts(p, t.kind) && reads(p, t));
/** Công cụ tích sẵn khi tài sản chưa cấu hình: mọi công cụ thụ động đọc được nó. */
export const defaultsFor = (plugins: Plugin[], t: Target) => usableFor(plugins, t).filter((p) => p.mode === "passive").map((p) => p.id);

/** Cấu hình quét của một tài sản: công cụ, lịch, tự động và trigger từ CI. */
export function ScanConfig({ target, plugins, me, reload }: { target: Target; plugins: Plugin[]; me: Me; reload: () => void }) {
  const usable = usableFor(plugins, target);
  const allowed = (p: Plugin) => p.mode === "passive" || target.verified;
  const [chosen, setChosen] = useState<string[]>(() =>
    target.plugins.length ? target.plugins.filter((id) => usable.some((p) => p.id === id)) : defaultsFor(plugins, target));
  const [every, setEvery] = useState(target.every_hours);
  const [enabled, setEnabled] = useState(target.enabled);
  const [key, setKey] = useState("");
  const [saved, setSaved] = useState(false);
  const action = useAction();
  const canEdit = me.role !== "viewer";
  const found = languages(target.exts ?? []);
  const url = `${location.origin}/api/hooks/${target.id}`;

  const act = (fn: () => Promise<unknown>) => (setSaved(false), action.run(async () => { await fn(); reload(); }));

  return (
    <>
      <section className="card">
        <h2>{t("Công cụ chạy cho tài sản này")}</h2>
        <p className="muted small">
          {found.length > 0 ? t("Ngôn ngữ nhận thấy: {0}. Chỉ hiện công cụ đọc được tài sản này.", found.join(", "))
            : target.kind === "git" ? t("Ngôn ngữ được nhận ở lượt quét đầu; công cụ không có file để đọc sẽ tự bỏ qua.") : t("Chỉ hiện công cụ đọc được tài sản này.")}
        </p>
        {Object.entries(categories).map(([cat, [label, about]]) => {
          const group = usable.filter((p) => p.category === cat);
          return group.length > 0 && (
            <fieldset key={cat} disabled={!canEdit}>
              <legend>{label} <span className="muted small">{about}</span></legend>
              <div className="tiles">
                {group.map((p) => (
                  <label key={p.id} className={`tile pick${chosen.includes(p.id) ? " on" : ""}${allowed(p) ? "" : " off"}`}>
                    <ToolIcon id={p.id} />
                    <span className="grow">
                      <strong>{nameOf(p.id)}</strong>
                      <small>{allowed(p) ? p.name : t("Cần xác minh quyền sở hữu trước")}</small>
                    </span>
                    <input type="checkbox" checked={chosen.includes(p.id)} disabled={!allowed(p)}
                      onChange={(e) => (setSaved(false), setChosen(e.target.checked ? [...chosen, p.id] : chosen.filter((id) => id !== p.id)))} />
                  </label>
                ))}
              </div>
            </fieldset>
          );
        })}
      </section>
      <section className="card">
        <h2>{t("Tự động quét")}</h2>
        <div className="row">
          <label>{t("Lịch")}<select value={every} disabled={!canEdit} onChange={(e) => (setSaved(false), setEvery(Number(e.target.value)))}>
              {schedules.map(([h, label]) => <option key={h} value={h}>{label}</option>)}
              {!schedules.some(([h]) => h === every) && <option value={every}>{scheduleName(every)}</option>}
            </select>
          </label>
          <label className="switch">
            <input type="checkbox" role="switch" checked={enabled} disabled={!canEdit} onChange={(e) => (setSaved(false), setEnabled(e.target.checked))} />
            <span>{t("Bật lịch và trigger")}</span>
          </label>
        </div>
      </section>
      {canEdit && (
        <div className="savebar">
          <span className="muted small">{saved ? t("Đã lưu.") : t("{0} công cụ được chọn", chosen.length)}</span>
          <button className="primary" disabled={action.busy} onClick={() => act(async () => { await call(`/targets/${target.id}/config`, { plugins: chosen, everyHours: every, enabled }, "PUT"); setSaved(true); })}>{t("Lưu cấu hình")}</button>
        </div>
      )}
      <ErrorNote text={action.error} />
      {me.role === "admin" && target.kind !== "source" && (
        <section className="card">
          <h2>{t("Quét khi push và pull request: GitHub, GitLab, CI")}</h2>
          <p className="muted small">{t("Một khóa dùng cho cả ba cách, chỉ chạy được cấu hình quét của tài sản này.")}{target.kind === "git" && " " + t("Webhook chỉ quét khi push vào {0}.", target.ref ? t("nhánh {0}", target.ref) : t("nhánh mặc định"))}</p>
          <div className="row">
            <button disabled={action.busy} onClick={() => (!target.has_hook || confirm(t("Khóa cũ sẽ ngừng hoạt động. Tạo khóa mới?"))) &&
              act(async () => setKey((await call<{ key: string }>(`/targets/${target.id}/hook`, {})).key))}>{target.has_hook ? t("Tạo khóa mới") : t("Tạo khóa trigger")}</button>
            {target.has_hook && <button disabled={action.busy} onClick={() => act(async () => { await call(`/targets/${target.id}/hook`, undefined, "DELETE"); setKey(""); })}>{t("Thu hồi khóa")}</button>}
          </div>
          {key && <p className="once small">{t("Lưu ngay, khóa chỉ hiện một lần:")}{" "}<code>{key}</code></p>}
          {(target.has_hook || key) && (
            <>
              <dl className="hook-url"><dt>{t("URL webhook")}</dt><dd><code>{url}</code></dd></dl>
              {["localhost", "127.0.0.1", "[::1]"].includes(location.hostname) && (
                <p className="note small">{t("Địa chỉ này chỉ gọi được từ máy đang chạy Crewduva Scan. GitHub.com và GitLab.com cần một địa chỉ HTTPS công khai trỏ tới Crewduva Scan.")}</p>
              )}
              <details>
                <summary>{t("Cài trên GitHub")}</summary>
                <ol className="small">
                  <li>{t("Vào kho, chọn Settings → Webhooks → Add webhook.")}</li>
                  <li>{t("Payload URL: URL webhook ở trên. Content type:")}{" "}<code>application/json</code>.</li>
                  <li>{t("Secret: khóa trigger. Chọn “Let me select individual events”, tích Pushes và Pull requests.")}</li>
                </ol>
                <p className="muted small">{t("Khóa tạo trước khi có mục này cần tạo lại thì GitHub mới xác thực được.")}</p>
              </details>
              <details>
                <summary>{t("Cài trên GitLab")}</summary>
                <ol className="small">
                  <li>{t("Vào project, chọn Settings → Webhooks → Add new webhook.")}</li>
                  <li>{t("URL: URL webhook ở trên. Secret token: khóa trigger.")}</li>
                  <li>{t("Chọn “Push events” và “Merge request events”.")}</li>
                </ol>
              </details>
              <details>
                <summary>{t("Gọi từ pipeline CI bằng curl")}</summary>
                <p className="small">{t("Đặt khóa vào biến bí mật")}{" "}<code>CREWDUVA_KEY</code>{" "}{t("của CI.")}</p>
                <pre className="code">{`curl -fsS -X POST \\\n  -H "Authorization: Bearer $CREWDUVA_KEY" \\\n  ${url}`}</pre>
              </details>
            </>
          )}
          {(target.has_hook || key) && target.kind === "git" && (
            <details>
              <summary>{t("Chặn merge trong CI khi mã có lỗi Nghiêm trọng hoặc Cao")}</summary>
              <p className="small">{t("Ví dụ GitHub Actions. Đặt khóa trigger vào secret")}{" "}<code>CREWDUVA_KEY</code>{t(", Crewduva Scan phải gọi được từ máy chạy CI.")}</p>
              <pre className="code">{`on: pull_request
jobs:
  crewduva:
    runs-on: ubuntu-latest
    steps:
      - env:
          CREWDUVA_KEY: \${{ secrets.CREWDUVA_KEY }}
          PR: \${{ github.event.number }}
          SHA: \${{ github.event.pull_request.head.sha }}
        run: |
          auth="Authorization: Bearer $CREWDUVA_KEY"
          curl -fsS -X POST -H "$auth" "${url}?pr=$PR&sha=$SHA"
          for i in $(seq 120); do
            out=$(curl -fsS -H "$auth" "${url}/pulls/$PR?sha=$SHA")
            [ "$(echo "$out" | jq -r .status)" != pending ] && break
            sleep 10
          done
          echo "$out"
          echo "$out" | jq -e '.status == "done" and .findings.critical + .findings.high == 0'`}</pre>
            </details>
          )}
        </section>
      )}
    </>
  );
}
