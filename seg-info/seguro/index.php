<?php
session_start();
require 'config.php';

$action  = $_GET['action'] ?? 'home';
$message = '';

// Gera um token CSRF por sessão (usado na troca de e-mail)
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// ------------------------------------------------------------
// [CORREÇÃO 1] Prepared Statement + [CORREÇÃO 4] password_verify
// ------------------------------------------------------------
if ($action === 'login' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = trim($_POST['username'] ?? '');
    $pass = $_POST['password'] ?? '';

    // CORRIGIDO: query com parâmetros, nunca concatenação -> imune a SQL Injection
    $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ?");
    $stmt->execute([$user]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    // CORRIGIDO: senha comparada via password_verify (hash), nunca em texto puro
    if ($row && password_verify($pass, $row['password'])) {
        // CORRIGIDO (Broken Auth): regenera o ID de sessão após autenticar,
        // evitando session fixation
        session_regenerate_id(true);
        $_SESSION['user']  = $row['username'];
        $_SESSION['email'] = $row['email'];
        $message = "Login realizado!";
    } else {
        // Mensagem genérica: não revela se o erro foi usuário ou senha
        $message = "Usuário ou senha inválidos.";
    }
}

if ($action === 'logout') {
    session_destroy();
    header('Location: index.php');
    exit;
}

// ------------------------------------------------------------
// [CORREÇÃO 2] Escapar saída para evitar XSS
// ------------------------------------------------------------
if ($action === 'comment' && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_SESSION['user'])) {
    $comment = $_POST['comment'] ?? '';
    $stmt = $pdo->prepare("INSERT INTO comments (username, comment) VALUES (?, ?)");
    $stmt->execute([$_SESSION['user'], $comment]);
    // O escape acontece na hora de exibir (htmlspecialchars), mais abaixo.
}

// ------------------------------------------------------------
// [CORREÇÃO 3] Verificação de token CSRF
// ------------------------------------------------------------
if ($action === 'change_email' && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_SESSION['user'])) {
    $tokenOk = isset($_POST['csrf_token']) && hash_equals($_SESSION['csrf_token'], $_POST['csrf_token']);

    if (!$tokenOk) {
        $message = "Requisição bloqueada: token CSRF inválido ou ausente.";
    } else {
        $newEmail = filter_var($_POST['email'] ?? '', FILTER_VALIDATE_EMAIL);
        if ($newEmail) {
            $stmt = $pdo->prepare("UPDATE users SET email = ? WHERE username = ?");
            $stmt->execute([$newEmail, $_SESSION['user']]);
            $_SESSION['email'] = $newEmail;
            $message = "E-mail atualizado com sucesso.";
        } else {
            $message = "E-mail inválido.";
        }
    }
}

$comments = $pdo->query("SELECT * FROM comments ORDER BY id DESC")->fetchAll(PDO::FETCH_ASSOC);
?>
<!DOCTYPE html>
<html lang="pt-br">
<head>
<meta charset="UTF-8">
<title>App SEGURO - Demo Segurança</title>
<style>
body{font-family:Arial;max-width:650px;margin:40px auto;background:#f4fbf5}
.box{border:2px solid #4caf50;padding:15px;margin-bottom:20px;border-radius:6px}
h1{color:#2e7d32} h2{color:#333;font-size:16px}
input,textarea{width:95%;padding:6px;margin:4px 0}
button{padding:6px 14px;background:#2e7d32;color:#fff;border:0;border-radius:4px;cursor:pointer}
.comment{background:#eee;padding:8px;margin:6px 0;border-radius:4px}
.msg{color:#2e7d32;font-weight:bold}
</style>
</head>
<body>
<h1>✅ Versão SEGURA</h1>
<p class="msg"><?php echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); ?></p>

<?php if (!isset($_SESSION['user'])): ?>
    <div class="box">
        <h2>Login (prepared statement + password_verify)</h2>
        <form method="post" action="index.php?action=login">
            <input name="username" placeholder="usuário">
            <input name="password" type="password" placeholder="senha">
            <button>Entrar</button>
        </form>
        <small>Usuários de teste: admin/123456 ou maria/senha123</small>
    </div>
<?php else: ?>
    <div class="box">
        <h2>Bem-vindo, <?php echo htmlspecialchars($_SESSION['user'], ENT_QUOTES, 'UTF-8'); ?>!</h2>
        <p>Email atual: <?php echo htmlspecialchars($_SESSION['email'], ENT_QUOTES, 'UTF-8'); ?></p>
        <a href="index.php?action=logout">Sair</a>
    </div>

    <div class="box">
        <h2>Trocar e-mail (protegido com token CSRF)</h2>
        <form method="post" action="index.php?action=change_email">
            <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
            <input name="email" placeholder="novo email" type="email">
            <button>Atualizar</button>
        </form>
    </div>

    <div class="box">
        <h2>Comentários (saída escapada)</h2>
        <form method="post" action="index.php?action=comment">
            <textarea name="comment" placeholder="Escreva algo..."></textarea>
            <button>Comentar</button>
        </form>
        <?php foreach ($comments as $c): ?>
            <div class="comment">
                <b><?php echo htmlspecialchars($c['username'], ENT_QUOTES, 'UTF-8'); ?>:</b>
                <?php echo htmlspecialchars($c['comment'], ENT_QUOTES, 'UTF-8'); // <-- saída escapada = sem XSS ?>
            </div>
        <?php endforeach; ?>
    </div>
<?php endif; ?>

</body>
</html>
