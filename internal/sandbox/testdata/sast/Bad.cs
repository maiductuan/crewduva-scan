class Bad {
  void F(string id, SqlConnection c) {
    var cmd = new SqlCommand("SELECT * FROM u WHERE id=" + id, c);
    var h = MD5.Create();
    var b = new BinaryFormatter();
  }
}
