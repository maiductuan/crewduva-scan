// SPDX-License-Identifier: AGPL-3.0-only

import { t } from "./i18n";
import { useState } from "react";
import { categories, useData, type Plugin } from "./api";
import { ErrorNote, Page } from "./ui";

const toolName: Record<string, string> = {
  sastops: "SastOps", "ast-grep": "ast-grep", bandit: "Bandit", gosec: "gosec", gitleaks: "Gitleaks", "osv-scanner": "OSV-Scanner", "trivy-fs": t("Trivy: mã nguồn"),
  "trivy-image": "Trivy: image", "trivy-config": t("Trivy: cấu hình"), subfinder: "Subfinder", nuclei: "Nuclei", "zap-baseline": "ZAP",
};
export const nameOf = (id: string) => (id.startsWith("import:") ? t("{0} (nhập)", id.slice(7)) : (toolName[id] ?? id));

/** Logo của dự án công cụ; plugin tự thêm không có logo thì hiện chữ cái đầu. */
export function ToolIcon({ id, small }: { id: string; small?: boolean }) {
  const [missing, setMissing] = useState(false);
  const cls = small ? "tool-icon small-icon" : "tool-icon";
  if (missing) return <span className={cls} aria-hidden="true">{id.charAt(0).toUpperCase()}</span>;
  return <img className={cls} src={`/tools/${id.replace(/-(fs|image|config|scanner|baseline)$/, "")}.png`} alt="" onError={() => setMissing(true)} />;
}

export function Tools() {
  const { data, error } = useData<Plugin[]>("/plugins");
  return (
    <Page title={t("Công cụ")} sub={data ? t("{0} công cụ mã nguồn mở đã cài", data.length) : ""}>
      <ErrorNote text={error} />
      {data && Object.entries(categories).map(([key, [label, about]]) => {
        const group = data.filter((p) => p.category === key);
        return group.length > 0 && (
          <section key={key} className="group">
            <h2>{label}</h2>
            <p className="muted small">{about}</p>
            <div className="tiles">
              {group.map((p) => (
                <div className="card tile" key={p.id}>
                  <ToolIcon id={p.id} />
                  <div>
                    <strong>{nameOf(p.id)}</strong>
                    <p className="muted small">{p.name}</p>
                  </div>
                </div>
              ))}
            </div>
          </section>
        );
      })}
    </Page>
  );
}
