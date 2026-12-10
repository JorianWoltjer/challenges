<?php
require_once 'include.php';
$files = get_files();
?>
<link rel="stylesheet" href="/style.css">
<h1>Uploaded Files</h1>
<?php if (count($files) === 0): ?>
    <p>No files uploaded yet.</p>
<?php else: ?>
    <ul>
        <?php foreach ($files as $file): ?>
            <li>
                <a href="/view.php?id=<?php echo $file['id']; ?>"><?php echo htmlspecialchars($file['name']); ?></a>
                - <a href="/delete.php?id=<?php echo $file['id']; ?>" onclick="return confirm('Are you sure you want to delete this file?');">Delete</a>
            </li>
        <?php endforeach; ?>
    </ul>
<?php endif; ?>
<h2>Upload a new file</h2>
<form action="upload.php" method="post" enctype="multipart/form-data">
    <input type="file" name="file" id="file" required>
    <input type="submit" value="Upload File" name="submit">
</form>