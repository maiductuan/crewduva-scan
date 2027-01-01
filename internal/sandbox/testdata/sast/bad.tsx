const cp = require("child_process"), crypto = require("crypto");
function f(req, db, el) {
  eval(req.query.a);
  cp.exec("ping " + req.query.host);
  db.query(`SELECT * FROM u WHERE id=${req.query.id}`);
  el.innerHTML = req.query.name;
  crypto.createHash("md5");
  return { rejectUnauthorized: false };
}
export const A = ({ html }: { html: string }) => <div dangerouslySetInnerHTML={{ __html: html }} />;
