# Как залить lanrecon на свой GitHub

Пошагово: аккаунт → токен → создание репозитория → push → обновления.

---

## 1. Аккаунт

1. Открой [github.com](https://github.com) → **Sign up**.
2. Почта + пароль + ник (например `goida`), подтверди почту.
3. Всё, аккаунт готов. Остальное можно делать из терминала.

---

## 2. Токен (Personal Access Token)

Пароль для git по HTTPS больше не работает — нужен токен.

**Классический токен (проще):**

1. Справа сверху аватар → **Settings**.
2. Внизу слева → **Developer settings**.
3. **Personal access tokens → Tokens (classic) → Generate new token → Generate new token (classic)**.
4. Название: `lanrecon-push`.
5. Expiration: 90 дней (или No expiration).
6. Отметь одну галочку: **`repo`** (полный доступ к репозиториям) — этого достаточно для push.
7. **Generate token** → скопируй строку `ghp_...`.

> ⚠️ Токен показывается **один раз**. Скопируй и сохрани (например,
> в менеджер паролей). Никогда не коммить его в код.

**Fine-grained (тоньше):**

1. **Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**.
2. Repository access: **All repositories** (или выбери lanrecon).
3. Permissions → **Contents: Read and write**.
4. Generate и скопируй.

---

## 3. Создание репозитория

### Вариант A — GitHub CLI (рекомендую)

```bash
# 1) поставить gh (Kali):
sudo apt-get install -y gh

# 2) авторизация (вставить токен из шага 2):
gh auth login
#   → GitHub.com → HTTPS → Authenticate Git with your GitHub credentials? Yes
#   → Paste an authentication token → вставь ghp_...

# 3) создать приватный репозиторий из текущей папки и запушить:
cd ~/Documents/deepseek-harness/default-workspace
gh repo create lanrecon --private --source=. --remote=origin --push
```

Всё: репозиторий создан, код уже на GitHub.

### Вариант B — через сайт + git

1. [github.com/new](https://github.com/new):
   - Repository name: `lanrecon`;
   - **Private** (обязательно — офенсив-тулкит);
   - README / .gitignore / license — **не добавляй** (они уже в проекте,
     иначе будет конфликт при push);
   - **Create repository**.
2. В терминале:

```bash
cd ~/Documents/deepseek-harness/default-workspace

# привязать remote (замени ТВОЙ_НИК):
git remote add origin https://github.com/ТВОЙ_НИК/lanrecon.git

git branch -M main
git push -u origin main
```

3. При запросе логина: имя пользователя = ник на GitHub,
   **пароль = токен `ghp_...`** (не обычный пароль!).

### Вариант C — по SSH (без токена при каждом push)

```bash
ssh-keygen -t ed25519 -C "твоя@почта"     # Enter-Enter без пароля
cat ~/.ssh/id_ed25519.pub                 # скопируй вывод
# GitHub → Settings → SSH and GPG keys → New SSH key → вставь → Add
ssh -T git@github.com                     # проверить: Hi ТВОЙ_НИК!

git remote add origin git@github.com:ТВОЙ_НИК/lanrecon.git
git branch -M main
git push -u origin main
```

---

## 4. Если репозиторий уже создан, но remote не привязан

```bash
git remote -v                  # посмотреть текущий
git remote set-url origin https://github.com/ТВОЙ_НИК/lanrecon.git
git push -u origin main
```

## 5. Обновления после правок

```bash
cd ~/Documents/deepseek-harness/default-workspace
git add -A
git commit -m "что изменил"
git push
```

## 6. Типичные ошибки

| Ошибка | Решение |
|---|---|
| `fatal: Authentication failed` | пароль по HTTPS — это **токен**, не пароль; или переключись на SSH |
| `remote origin already exists` | `git remote set-url origin <новый-url>` |
| `failed to push ... (fetch first)` | на сайте создался README → `git pull --rebase origin main`, затем `git push` |
| `*** Please tell me who you are` | `git config user.name "Ты"` и `git config user.email "почта"` |
| коммиты не отображаются на GitHub | проверь ветку: `git push -u origin main` |
| `gh auth login` завис | выбери HTTPS и вставь токен вручную |

## 7. Проверка результата

```bash
git remote -v
git log --oneline -3
# и открой https://github.com/ТВОЙ_НИК/lanrecon — должен лежать код
```
