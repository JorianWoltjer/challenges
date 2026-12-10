<?php
require_once 'include.php';

$files = get_files();
if (!isset($_GET['id']) || !is_numeric($_GET['id']) || $_GET['id'] < 0 || $_GET['id'] >= count($files)) {
    echo "Invalid file ID.";
    exit();
}
$file = $files[$_GET['id']];
$ciphertext = file_get_contents($file['path']);
$plaintext = openssl_decrypt($ciphertext, 'AES-256-ECB', $key, OPENSSL_RAW_DATA);
?>
<link rel="stylesheet" href="/style.css">
<h1>Viewing File: <?php echo htmlspecialchars($file['name']); ?></h1>
<pre><?php echo htmlspecialchars($plaintext); ?></pre>
<a href="index.php">Back to file list</a>