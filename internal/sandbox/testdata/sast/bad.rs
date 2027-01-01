use std::process::Command;
fn f(q: &str, db: &Db) {
    Command::new("sh").arg("-c").arg(q).output();
    db.execute(&format!("SELECT * FROM u WHERE id={}", q));
}
