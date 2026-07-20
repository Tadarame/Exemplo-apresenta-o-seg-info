# Demo de Segurança da Informação — Vulnerável x Seguro

Duas pastas com o **mesmo app** (login, comentários, troca de e-mail):

- `vulneravel/` → contém de propósito: SQL Injection, XSS, CSRF e Broken Authentication.
- `seguro/` → mesma funcionalidade, corrigida.

## Como rodar (precisa de PHP instalado, com extensão sqlite3/pdo_sqlite)

```bash
# versão vulnerável
cd vulneravel
php -S localhost:8000

# versão segura (em outro terminal, outra porta)
cd seguro
php -S localhost:8001
```

Depois acesse `http://localhost:8000` e `http://localhost:8001` no navegador.

O banco de dados (`database.sqlite`) é criado automaticamente na primeira execução,
já com dois usuários de teste: `admin/123456` e `maria/senha123`.

## Testes para reproduzir os ataques (só na versão vulnerável!)

1. **SQL Injection**: no campo usuário, digite `admin' --` e qualquer senha → loga sem saber a senha.
2. **XSS**: no campo de comentário, digite `<script>alert('hackeado')</script>` → o script executa para quem visualizar a página.
3. **CSRF**: veja que o formulário de troca de e-mail não tem token nenhum — qualquer site externo poderia montar um form escondido apontando para essa URL.
4. **Broken Authentication**: abra o arquivo `database.sqlite` e veja que a senha está gravada em texto puro.

Na versão segura, os mesmos testes **não funcionam** — e o código comentado explica o porquê linha a linha.
