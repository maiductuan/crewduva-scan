import CryptoKit
func f(q: String, db: DB) {
    let h = Insecure.MD5.hash(data: Data(q.utf8))
    db.execute("SELECT * FROM u WHERE id=\(q)")
}
