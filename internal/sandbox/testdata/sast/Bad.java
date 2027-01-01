class Bad {
  void f(String x, java.sql.Statement s, java.io.InputStream in) throws Exception {
    Runtime.getRuntime().exec(x);
    s.executeQuery("SELECT * FROM u WHERE id=" + x);
    java.security.MessageDigest.getInstance("MD5");
    MessageDigest.getInstance("SHA-1");
    Cipher.getInstance("AES/ECB/PKCS5Padding");
    new ObjectInputStream(in);
  }
}
