<?php
// ============================================================
// CONFIG - VERSÃO VULNERÁVEL (fins didáticos)
// ============================================================
$dbFile = __DIR__ . '/database.sqlite';
$isNew  = !file_exists($dbFile);

$pdo = new PDO('sqlite:' . $dbFile);
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

if ($isNew) {
    $pdo->exec("CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        email TEXT
    )");

    $pdo->exec("CREATE TABLE comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        comment TEXT
    )");

    // ERRO: senha gravada em TEXTO PURO (sem hash)
    $stmt = $pdo->prepare("INSERT INTO users (username, password, email) VALUES (?, ?, ?)");
    $stmt->execute(['admin', '123456', 'admin@empresa.com']);
    $stmt->execute(['maria', 'senha123', 'maria@empresa.com']);
}
