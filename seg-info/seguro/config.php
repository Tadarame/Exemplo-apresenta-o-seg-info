<?php
// ============================================================
// CONFIG - VERSÃO SEGURA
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

    // CORREÇÃO: senha gravada com hash (password_hash), nunca em texto puro
    $stmt = $pdo->prepare("INSERT INTO users (username, password, email) VALUES (?, ?, ?)");
    $stmt->execute(['admin', password_hash('123456', PASSWORD_DEFAULT), 'admin@empresa.com']);
    $stmt->execute(['maria', password_hash('senha123', PASSWORD_DEFAULT), 'maria@empresa.com']);
}
