class Good {
  void F(SqlConnection c) {
    var cmd = new SqlCommand("SELECT * FROM u WHERE id=@id", c);
    var h = SHA256.Create();
  }
}
