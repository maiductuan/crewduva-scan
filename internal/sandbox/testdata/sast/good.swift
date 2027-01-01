import CryptoKit
func f(q: String) {
    let h = SHA256.hash(data: Data(q.utf8))
}
