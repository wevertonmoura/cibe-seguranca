# 🔐 Cofre de Senhas Criptografado

**Projeto Integrador — Segurança da Informação**  
FICR — Faculdade Católica Imaculada Conceição do Recife

---

## Tecnologias de Segurança

| Componente | Tecnologia | Finalidade |
|---|---|---|
| KDF | **Argon2id** (t=3, m=64MB, p=4) | Derivação de chave a partir da master password |
| Cifragem | **AES-256-GCM** | Cifragem autenticada de cada credencial |
| Salt/Nonce | `os.urandom` | Geração criptograficamente segura |
| Anti Brute-Force | Contador de falhas + bloqueio | Proteção contra ataques de dicionário |
| Alertas | **Telegram Bot + Discord Webhook** | Monitoramento em tempo real |

---

## Instalação

```bash
# 1. Clone o repositório
git clone <url-do-repositório>
cd cofre-senhas

# 2. Crie e ative o ambiente virtual
python -m venv venv
source venv/bin/activate        # Linux/macOS
venv\Scripts\activate           # Windows

# 3. Instale as dependências
pip install -r requirements.txt

# 4. Configure as variáveis de ambiente
cp .env.example .env
# Edite .env com seus tokens do Telegram e Discord (opcional)

# 5. Execute
python app.py
```

Acesse: **http://localhost:5000**

---

## Uso

1. Na primeira execução, crie a **master password** (mínimo 12 caracteres)
2. Faça login com a master password
3. Adicione credenciais — cada uma é cifrada individualmente
4. Clique em uma senha para revelá-la (desfoque)
5. Use o botão **Copiar** para copiar sem exibir na tela

---

## Estrutura do Projeto

```
cofre-senhas/
├── app.py              # Aplicação Flask (rotas e lógica)
├── crypto_engine.py    # AES-256-GCM + Argon2id + gerador de senhas
├── database.py         # Persistência SQLite + controle brute-force
├── alerts.py           # Telegram Bot + Discord Webhook
├── requirements.txt
├── .env.example
├── instance/
│   └── vault.db        # Banco SQLite (gerado automaticamente)
└── templates/
    ├── base.html
    ├── setup.html
    ├── login.html
    ├── vault.html
    ├── credential_form.html
    ├── history.html
    └── settings.html
```

---

## Segurança: O Que o Banco Armazena

```
vault_config:
  master_hash  = $argon2id$v=19$m=65536,t=3,p=4$...  ← nunca a senha em texto
  kdf_salt     = base64(16 bytes aleatórios)

credentials:
  password_enc = base64(nonce):base64(ciphertext+tag)  ← AES-256-GCM
```

A master password **nunca é armazenada**. Apenas seu hash Argon2id.  
As credenciais **nunca ficam em texto claro** no banco.
