<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start([
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
    'use_strict_mode' => true,
    'use_only_cookies' => true,
]);

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token    = is_string($_POST['csrf_token'] ?? null) ? $_POST['csrf_token'] : null;
    $username = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
    $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';

    if (!csrf_validate($token)) {
        http_response_code(403);
        $error = 'Invalid or missing CSRF token. Please try again.';
    } elseif (!preg_match('/^[A-Za-z0-9_]{3,50}$/', $username)) {
        http_response_code(422);
        $error = 'Username must be 3-50 characters (letters, numbers, underscore).';
    } elseif (strlen($password) < 8) {
        http_response_code(422);
        $error = 'Password must be at least 8 characters.';
    } elseif (!user_create($username, $password)) {
        http_response_code(409);
        $error = 'That username is already taken.';
    } else {
        header('Location: login.php', true, 302);
        exit;
    }
}

$csrf = csrf_token();
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error !== ''): ?>
    <p style="color:red"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
    <label>Username <input name="username" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p><a href="login.php">Already have an account? Log in</a></p>
</body></html>