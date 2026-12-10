<?php
require_once 'include.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!is_dir($uploadDir)) {
        mkdir($uploadDir, 0755, true);
    }

    if (isset($_FILES['file']) && $_FILES['file']['error'] === UPLOAD_ERR_OK) {
        $fullname = basename($_FILES['file']['name']);
        $filename = pathinfo($fullname, PATHINFO_FILENAME);
        $extension = pathinfo($fullname, PATHINFO_EXTENSION);
        $uniqueSuffix = bin2hex(random_bytes(8));  // Avoid duplicate names
        $targetFile = $uploadDir . $filename . '_' . $uniqueSuffix . '.' . $extension;

        $plaintext = file_get_contents($_FILES['file']['tmp_name']);
        $ciphertext = openssl_encrypt($plaintext, 'AES-256-ECB', $key, OPENSSL_RAW_DATA);

        if (file_put_contents($targetFile, $ciphertext) !== false) {
            header('Location: index.php');
            exit();
        } else {
            echo "Sorry, there was an error saving the encrypted file.";
        }
    } else {
        echo "No file uploaded or upload error.";
    }
} else {
    echo "Invalid request method.";
}
