// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState, type FormEvent } from "react";
import { call, useData, type Me } from "./api";
import { IgnoreList } from "./ignores";
import { Empty, ErrorNote, Page, useAction, when } from "./ui";

type Member = { id: number; email: string; role: Me["role"]; created_at: string };
type Token = { id: number; name: string; created_at: string; last_used_at: string | null };

const roleName = { admin: t("Quản trị"), member: t("Thành viên"), viewer: t("Chỉ xem") };

function Password() {
  const action = useAction();
  const [done, setDone] = useState(false);
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    setDone(false);
    action.run(async () => {
      await call("/password", Object.fromEntries(new FormData(form)));
      form.reset();
      setDone(true);
    });
  };
  return (
    <form className="card form" onSubmit={submit}>
      <h2>{t("Đổi mật khẩu")}</h2>
      <label>{t("Mật khẩu hiện tại")}<input name="current" type="password" required autoComplete="current-password" /></label>
      <label>{t("Mật khẩu mới, từ 12 ký tự")}<input name="next" type="password" required minLength={12} autoComplete="new-password" /></label>
      <ErrorNote text={action.error} />
      {done && <p role="status">{t("Đã đổi. Các phiên khác đã bị đăng xuất.")}</p>}
      <button className="primary" disabled={action.busy}>{t("Đổi mật khẩu")}</button>
    </form>
  );
}

/** Giá trị bí mật chỉ hiện một lần, ngay sau khi tạo. */
const Once = ({ label, value }: { label: string; value: string }) =>
  value ? <p className="once" role="status">{label}{" "}{t("(chỉ hiện lần này):")}{" "}<code>{value}</code></p> : null;

function Members({ me }: { me: Me }) {
  const { data, error, reload } = useData<Member[]>("/members");
  const action = useAction();
  const [password, setPassword] = useState("");
  const add = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    action.run(async () => {
      const out = await call<{ password: string }>("/members", Object.fromEntries(new FormData(form)));
      setPassword(out.password);
      form.reset();
      reload();
    });
  };
  return (
    <section className="card form">
      <h2>{t("Thành viên")}</h2>
      <form className="filters" onSubmit={add}>
        <input name="email" type="email" required placeholder="email@congty.vn" aria-label={t("Email thành viên mới")} />
        <select name="role" aria-label={t("Vai trò")} defaultValue="member">
          {Object.entries(roleName).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <button disabled={action.busy}>{t("Thêm")}</button>
      </form>
      <Once label={t("Mật khẩu tạm")} value={password} />
      <ErrorNote text={action.error || error} />
      <table>
        <tbody>
          {data?.map((m) => (
            <tr key={m.id}>
              <td className="strong">{m.email}</td>
              <td>{roleName[m.role]}</td>
              <td className="num">
                {m.email !== me.email && (
                  <button disabled={action.busy} onClick={() => confirm(t("Xóa {0}?", m.email)) && action.run(async () => { await call(`/members/${m.id}`, undefined, "DELETE"); reload(); })}>{t("Xóa")}</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function Tokens() {
  const { data, error, reload } = useData<Token[]>("/tokens");
  const action = useAction();
  const [name, setName] = useState("");
  const [token, setToken] = useState("");
  return (
    <section className="card form">
      <h2>{t("Khóa API cho CI")}</h2>
      <p className="muted small">{t("Chỉ dùng được để nộp báo cáo SARIF lên")}{" "}<code>/api/import</code>.</p>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); action.run(async () => { setToken((await call<{ token: string }>("/tokens", { name })).token); setName(""); reload(); }); }}>
        <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="github-actions" aria-label={t("Tên khóa")} />
        <button disabled={action.busy}>{t("Tạo khóa")}</button>
      </form>
      <Once label={t("Khóa")} value={token} />
      {token && <pre className="code">{`curl -sf ${location.origin}/api/import \\
  -H "Authorization: Bearer $CREWDUVA_TOKEN" -H "X-Crewduva: 1" \\
  --data "{\\"target\\":\\"du-an\\",\\"tool\\":\\"trivy\\",\\"sarif\\":$(cat report.sarif)}"`}</pre>}
      <ErrorNote text={action.error || error} />
      {data?.length === 0 ? <Empty>{t("Chưa có khóa nào.")}</Empty> : (
        <table>
          <tbody>
            {data?.map((token) => (
              <tr key={token.id}>
                <td className="strong">{token.name}</td>
                <td className="muted">{token.last_used_at ? t("Dùng lần cuối {0}", when(token.last_used_at)) : t("Chưa dùng")}</td>
                <td className="num"><button disabled={action.busy} onClick={() => action.run(async () => { await call(`/tokens/${token.id}`, undefined, "DELETE"); reload(); })}>{t("Thu hồi")}</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function Settings({ me }: { me: Me }) {
  return (
    <Page title={t("Cài đặt")} sub={`${me.email} · ${roleName[me.role]}`}>
      <div className="two">
        <Password />
        {me.role === "admin" && <Tokens />}
      </div>
      {me.role === "admin" && <Members me={me} />}
      <IgnoreList me={me} />
    </Page>
  );
}
