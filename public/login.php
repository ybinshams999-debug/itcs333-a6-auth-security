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
    } else {
        $user = $username !== '' ? user_find($username) : null;
        if ($user !== null && password_verify($password, $user['password_hash'])) {
            session_regenerate_id(true);
            $_SESSION['user_id']  = (int)$user['id'];
            $_SESSION['username'] = $user['username'];
            unset($_SESSION['csrf_token']);
            header('Location: dashboard.php', true, 302);
            exit;
        }
        http_response_code(401);
        $error = 'Invalid username or password.';
    }
}

$csrf = csrf_token();
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <?php if ($error !== ''): ?>
    <p style="color:red"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8') ?>">
    <label>Username <input name="username" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p><a href="register.php">No account? Register</a></p>
</body></html>