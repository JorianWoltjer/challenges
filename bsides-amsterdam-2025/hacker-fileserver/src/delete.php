<?php
require_once 'include.php';

$files = get_files();
if (!isset($_GET['id']) || !is_numeric($_GET['id']) || $_GET['id'] < 0 || $_GET['id'] >= count($files)) {
    echo "Invalid file ID.";
    exit();
}
$file = $files[$_GET['id']];

unlink($file['path']);
header('Location: index.php');
