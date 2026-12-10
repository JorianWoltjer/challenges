<?php
$uploadDir = __DIR__ . '/uploads/';
$key = "Th1s1s_3NcRYpT1On-At_R3St-r1GhT?";

function get_files()
{
    global $uploadDir;
    $files = [];
    $i = 0;
    foreach (scandir($uploadDir) as $file) {
        if ($file === '.' || $file === '..') continue;

        $filename = pathinfo($file, PATHINFO_FILENAME);
        $extension = pathinfo($file, PATHINFO_EXTENSION);
        $filename = substr($filename, 0, strrpos($filename, '_'));  // Remove unique suffix
        if ($extension) {
            $filename .= '.' . $extension;
        }
        $files[] = [
            "path" => $uploadDir . $file,
            "name" => $filename,  // Display name
            "id" => $i++,
        ];
    }
    return $files;
}
