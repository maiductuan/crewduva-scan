fun g(s: java.sql.Statement) {
    Runtime.getRuntime().exec("ls")
    s.executeQuery("SELECT 1")
    MessageDigest.getInstance("SHA-256")
}
