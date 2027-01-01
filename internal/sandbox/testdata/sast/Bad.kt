fun f(x: String, s: java.sql.Statement) {
    Runtime.getRuntime().exec(x)
    s.executeQuery("SELECT * FROM u WHERE id=$x")
    MessageDigest.getInstance("MD5")
}
