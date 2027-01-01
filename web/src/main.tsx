// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { StrictMode, useEffect, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { call, type Me } from "./api";
import { Asset, Assets } from "./assets";
import { Dashboard } from "./dashboard";
import { Findings } from "./findings";
import { useRoute } from "./router";
import { Runs } from "./runs";
import { Settings } from "./settings";
import { Tools } from "./tools";
import { ErrorNote, Icon, LangSwitch, Logo } from "./ui";
import "./styles.css";

const main = [["", "grid", t("Tổng quan")], ["assets", "nodes", t("Tài sản")], ["findings", "bug", t("Phát hiện")], ["runs", "target", t("Lượt quét")]] as const;
const system = [["tools", "plug", t("Công cụ")], ["settings", "gear", t("Cài đặt")]] as const;

function Login({ onDone }: { onDone: () => void }) {
  const [signup, setSignup] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = Object.fromEntries(new FormData(e.currentTarget));
    setBusy(true);
    try {
      await call(signup ? "/register" : "/login", { org: "", ...form });
      onDone();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="login">
      <form className="card form" onSubmit={submit}>
        <Logo />
        <h1>{signup ? t("Tạo tổ chức") : t("Đăng nhập")}</h1>
        {signup && <label>{t("Tên tổ chức")}<input name="org" required maxLength={100} autoComplete="organization" /></label>}
        <label>{t("Email")}<input name="email" type="email" required autoComplete="username" /></label>
        <label>{t("Mật khẩu")}<input name="password" type="password" required minLength={signup ? 12 : 1} autoComplete={signup ? "new-password" : "current-password"} /></label>
        <ErrorNote text={error} />
        <button className="primary" disabled={busy}>{signup ? t("Tạo tài khoản") : t("Đăng nhập")}</button>
        <button type="button" className="link" onClick={() => (setSignup(!signup), setError(""))}>
          {signup ? t("Đã có tài khoản? Đăng nhập") : t("Chưa có tài khoản? Đăng ký")}
        </button>
        <LangSwitch />
      </form>
    </div>
  );
}

function App() {
  const [me, setMe] = useState<Me | null>();
  const route = useRoute();
  const load = () => call<Me>("/me").then(setMe, () => setMe(null));
  useEffect(() => {
    load();
    const onLogout = () => setMe(null);
    window.addEventListener("crewduva:logout", onLogout);
    return () => window.removeEventListener("crewduva:logout", onLogout);
  }, []);

  if (me === undefined) return null;
  if (me === null) return <Login onDone={load} />;
  const [page = "", id, tab = ""] = route.path;
  const view = () => {
    switch (page) {
      case "assets": return id ? <Asset key={id} me={me} id={Number(id)} tab={tab} /> : <Assets me={me} />;
      case "findings": return <Findings key={route.hash} me={me} initial={Object.fromEntries(route.query)} />;
      case "runs": return <Runs me={me} />;
      case "tools": return <Tools />;
      case "settings": return <Settings me={me} />;
      default: return <Dashboard me={me} query={route.query} />;
    }
  };
  const link = ([path, icon, label]: readonly [string, string, string]) => (
    <a key={path} href={`#/${path}`} aria-current={page === path ? "page" : undefined}><Icon name={icon} />{label}</a>
  );
  return (
    <div className="shell">
      <aside>
        <a href="#/" aria-label={t("Crewduva Scan, trang Tổng quan")}><Logo /></a>
        <p className="nav-title">{t("Theo dõi")}</p>
        <nav aria-label={t("Chính")}>{main.map(link)}</nav>
        <p className="nav-title">{t("Hệ thống")}</p>
        <nav aria-label={t("Hệ thống")}>{system.map(link)}</nav>
        <a className="source-link" href="/docs.html" target="_blank" rel="noreferrer">API (Swagger)</a>
        <LangSwitch />
        <div className="me">
          <i aria-hidden="true">{me.org.slice(0, 1).toUpperCase()}</i>
          <span><strong>{me.org}</strong><small>{me.email}</small></span>
          <button className="icon-button" aria-label={t("Đăng xuất")} title={t("Đăng xuất")} onClick={() => call("/logout", {}).finally(() => setMe(null))}><Icon name="out" /></button>
        </div>
        {/* Bản đã sửa đổi chạy cho người khác dùng phải chỉ tới mã của chính nó (AGPL điều 13). */}
        {import.meta.env.VITE_SOURCE_URL && <a className="source-link" href={import.meta.env.VITE_SOURCE_URL} target="_blank" rel="noreferrer">{t("Mã nguồn")}</a>}
      </aside>
      <main>{view()}</main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
