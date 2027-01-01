const cp = require("child_process"), crypto = require("crypto");
function f(req, db, el) {
  eval("1 + 1");
  cp.exec("ls");
  db.query("SELECT * FROM u WHERE id=$1", [req.query.id]);
  /a+/.exec(req.query.a);
  el.innerHTML = "<b>x</b>";
  el.textContent = req.query.name;
  crypto.createHash("sha256");
  return { rejectUnauthorized: true };
}
