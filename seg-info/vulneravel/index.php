<?php
session_start();
require 'config.php';

$action  = $_GET['action'] ?? 'home';
$message = '';

// ------------------------------------------------------------
// [ERRO 1] SQL INJECTION + [ERRO 4] BROKEN AUTHENTICATION
// ------------------------------------------------------------
if ($action === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = $_POST['username'];
    $pass = $_POST['password'];

    // VULNERÁVEL: dados do usuário concatenados direto na query.
    // Exemplo de ataque no campo username: admin' -- 
    $sql = "SELECT * FROM users WHERE username = '$user' AND password = '$pass'";
    $row = $pdo->query($sql)->fetch(PDO::FETCH_ASSOC);

    if ($row) {
        // VULNERÁVEL (Broken Auth): não regenera o ID de sessão após login,
        // facilitando session fixation.
        $_SESSION['user']  = $row['username'];
        $_SESSION['email'] = $row['email'];
        $message = "Login realizado!";
    } else {
        $message = "Usuário ou senha inválidos.";
    }
}

if ($action === 'logout') {
    session_destroy();
    header('Location: index.php');
    exit;
}

// ------------------------------------------------------------
// [ERRO 2] XSS (Cross-Site Scripting)
// ------------------------------------------------------------
if ($action === 'comment' && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_SESSION['user'])) {
    $comment = $_POST['comment'];
    $stmt = $pdo->prepare("INSERT INTO comments (username, comment) VALUES (?, ?)");
    $stmt->execute([$_SESSION['user'], $comment]);
    // O INSERT até é seguro (prepared statement), mas o problema vulnerável
    // está na hora de EXIBIR o comentário mais abaixo, sem escapar o HTML.
}

// ------------------------------------------------------------
// [ERRO 3] CSRF (Cross-Site Request Forgery)
// ------------------------------------------------------------
if ($action === 'change_email' && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_SESSION['user'])) {
    // VULNERÁVEL: nenhuma verificação de token. Qualquer site externo pode
    // montar um formulário escondido apontando para essa URL e, se a vítima
    // estiver logada, o e-mail dela é trocado sem que ela saiba.
    $newEmail = $_POST['email'];
    $stmt = $pdo->prepare("UPDATE users SET email = ? WHERE username = ?");
    $stmt->execute([$newEmail, $_SESSION['user']]);
    $_SESSION['email'] = $newEmail;
    $message = "E-mail atualizado para: $newEmail";
}

$comments = $pdo->query("SELECT * FROM comments ORDER BY id DESC")->fetchAll(PDO::FETCH_ASSOC);
?>
<!DOCTYPE html>
<html lang="pt-br">
<head>
<meta charset="UTF-8">
<title>App VULNERÁVEL - Demo Segurança</title>
<style>
body{font-family:Arial;max-width:650px;margin:40px auto;background:#fff5f5}
.box{border:2px solid #d9534f;padding:15px;margin-bottom:20px;border-radius:6px}
h1{color:#d9534f} h2{color:#333;font-size:16px}
input,textarea{width:95%;padding:6px;margin:4px 0}
button{padding:6px 14px;background:#d9534f;color:#fff;border:0;border-radius:4px;cursor:pointer}
.comment{background:#eee;padding:8px;margin:6px 0;border-radius:4px}
.msg{color:green;font-weight:bold}
</style>
</head>
<body>
<h1>⚠️ Versão VULNERÁVEL (não usar em produção!)</h1>
<p class="msg"><?php echo $message; ?></p>

<?php if (!isset($_SESSION['user'])): ?>
    <div class="box">
        <h2>Login (SQL Injection + Broken Auth)</h2>
        <form method="post" action="index.php?action=login">
            <input name="username" placeholder="usuário (tente: admin' -- )">
            <input name="password" type="password" placeholder="senha">
            <button>Entrar</button>
        </form>
        <small>Usuários de teste: admin/123456 ou maria/senha123</small>
    </div>
<?php else: ?>
    <div class="box">
        <h2>Bem-vindo, <?php echo $_SESSION['user']; ?>!</h2>
        <p>Email atual: <?php echo $_SESSION['email']; ?></p>
        <a href="index.php?action=logout">Sair</a>
    </div>

    <div class="box">
        <h2>Trocar e-mail (CSRF)</h2>
        <form method="post" action="index.php?action=change_email">
            <input name="email" placeholder="novo email">
            <button>Atualizar</button>
        </form>
        <small>Repare: não existe token nenhum nesse formulário.</small>
    </div>

    <div class="box">
        <h2>Comentários (XSS)</h2>
        <form method="post" action="index.php?action=comment">
            <textarea name="comment" placeholder="Escreva algo... tente: &lt;script&gt;alert(1)&lt;/script&gt;"></textarea>
            <button>Comentar</button>
        </form>
        <?php foreach ($comments as $c): ?>
            <div class="comment">
                <b><?php echo $c['username']; ?>:</b>
                <?php echo $c['comment']; // <-- saída SEM escapar = XSS ?>
            </div>
        <?php endforeach; ?>
    </div>
<?php endif; ?>

</body>
</html>
