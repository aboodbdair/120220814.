<?php
session_start();

// Initialize storage
if (!isset($_SESSION['hashed_password'])) {
    $_SESSION['hashed_password'] = null;
}

// CSRF token (simple)
if (!isset($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(16));
}

// Encrypt (hash) the password and save to session
function encryptPassword($password) {
    if ($password === '') return ['success' => false, 'message' => 'يرجى إدخال كلمة مرور.'];
    $_SESSION['hashed_password'] = password_hash($password, PASSWORD_DEFAULT);
    return ['success' => true, 'message' => 'تم تشفير كلمة المرور وحفظها بنجاح ✓'];
}

// Verify password against saved hash
function verifyPassword($password) {
    if ($password === '') return ['success' => false, 'message' => 'يرجى إدخال كلمة مرور.'];
    if (empty($_SESSION['hashed_password'])) return ['success' => false, 'message' => 'لم يتم حفظ كلمة مرور بعد. قم بالتشفير أولاً.'];
    return password_verify($password, $_SESSION['hashed_password'])
        ? ['success' => true, 'message' => 'مطابق ✓ كلمة المرور صحيحة']
        : ['success' => false, 'message' => 'غير مطابق ✗ كلمة المرور خاطئة'];
}

$message = '';
$hash_status = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $message = 'خطأ في التحقق الأمني.';
    } else {
        $pwd = isset($_POST['password']) ? (string)$_POST['password'] : '';
        if (isset($_POST['encrypt'])) {
            $res = encryptPassword($pwd);
            if ($res['success']) $hash_status = $res['message']; else $message = $res['message'];
        } elseif (isset($_POST['decrypt'])) {
            $res = verifyPassword($pwd);
            $message = $res['message'];
        }
    }
}
?>

<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="utf-8">
    <title>تشفير والتحقق من كلمة المرور</title>
    <link rel="stylesheet" href="style.css">
    <style>/* small inline fallback */ .inline{display:inline-block;margin:6px 0}</style>
</head>
<body>
  <div class="container">
    <h1>تشفير والتحقق من كلمة المرور</h1>
    <form method="post">
      <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
      <label for="password">أدخل كلمة المرور:</label>
      <input id="password" name="password" type="password" required>
      <label class="inline"><input id="show_password" type="checkbox"> إظهار كلمة المرور</label>
      <button name="encrypt" type="submit">تشفير وحفظ</button>
      <button name="decrypt" type="submit">التحقق من كلمة المرور</button>
    </form>

    <?php if ($hash_status): ?>
      <p style="color:green"><?php echo htmlspecialchars($hash_status); ?></p>
    <?php endif; ?>

    <?php if ($message): ?>
      <p><?php echo htmlspecialchars($message); ?></p>
    <?php endif; ?>

    <?php if (!empty($_SESSION['hashed_password'])): ?>
      <p><small>الكود المشفر: <code style="word-break:break-all"><?php echo substr($_SESSION['hashed_password'],0,60); ?>...</code></small></p>
    <?php endif; ?>
  </div>

  <script>
    document.getElementById('show_password').addEventListener('change', function(){
      var p = document.getElementById('password');
      p.type = this.checked ? 'text' : 'password';
    });
  </script>
</body>
</html>