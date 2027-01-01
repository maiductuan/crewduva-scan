<?php
system("ls");
$d = json_decode($_COOKIE['d']);
mysqli_query($db, "SELECT 1");
$s = $db->prepare("SELECT * FROM u WHERE id=?");
echo htmlspecialchars($_GET['n']);
include "header.php";
