<?php
eval($_GET['a']);
system($_GET['c']);
$d = unserialize($_COOKIE['d']);
mysqli_query($db, "SELECT * FROM u WHERE id=" . $_GET['id']);
echo $_GET['n'];
include $_GET['page'];
