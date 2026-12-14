# Задача 3_2_1: Авторизация и подписанные cookie-сессии (`AuthManager`)

- **Спринт**: `3` (Фоновые сервисы, SQLite-хранилище метрик, авторизация и REST API)
- **Ветка задачи**: `3_2`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: нет

## Контекст и цель
Согласно разделам 8, 9, 10 и 11 `docs/specification.md`, вход в Web-UI и доступ к защищённым эндпоинтам REST API выполняются по паролю администратора:
- хэш пароля хранится отдельно от `configs/settings.json` — в runtime-файле `data/auth.json` с использованием **PBKDF2-HMAC-SHA256** и случайной соли (через стандартный `hashlib`);
- при первичной инициализации подхватывается начальный пароль из `.admin_initial_password` (если `data/auth.json` ещё не создан);
- cookie-сессии подписываются секретом из файла `.ui_secret` (генерируется автоматически при отсутствии), передаются с флагами `HttpOnly; SameSite=Strict` и живут `SESSION_TTL` секунд (по умолчанию `86400`);
- смена пароля требует проверки текущего пароля и должна инвалидировать ранее выданные сессии.

Цель подзадачи — реализовать модуль `mynet/auth.py` (включая CLI для `setup-webui.sh --pass`) и покрыть его unit-тестами в `tests/test_auth.py`.

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/auth.py` — модуль `AuthManager`, хэширование PBKDF2-HMAC-SHA256, подпись/проверка HMAC-токенов, сборка/парсинг cookie и CLI.
- `tests/test_auth.py` — unit-тесты на инициализацию, хэширование, вход, валидацию/истечение/подделку токенов, смену пароля с инвалидацией старых сессий, парсинг `Cookie` и CLI.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 8 («Авторизация и безопасность сессий»), 9, 10, 11.
- `mynet/constants.py` — `DEFAULT_AUTH_PATH`, `DEFAULT_UI_SECRET_PATH`, `DEFAULT_INITIAL_PASSWORD_PATH`, `BadRequestError`, `UnauthorizedError`.
- `mynet/env.py` — `DEFAULT_SESSION_TTL`, `EnvConfig`.

## Что нужно сделать (ТЗ)

1. **Константы и экспорт (`__all__`) в `mynet/auth.py`**:
   - `SESSION_COOKIE_NAME: str = "mynet_session"`
   - `PBKDF2_ALGORITHM: str = "pbkdf2_hmac_sha256"`
   - `PBKDF2_ITERATIONS: int = 200_000` (высокая криптостойкость при быстром отклике в тестах и на слабых VPS; допускать переопределение через параметр конструктора `pbkdf2_iterations` для ускорения unit-тестов)
   - `MIN_PASSWORD_LENGTH: int = 4`
   - `MAX_PASSWORD_LENGTH: int = 256`
   - Экспортировать `AuthManager`, `SESSION_COOKIE_NAME`, `PBKDF2_ALGORITHM`, `PBKDF2_ITERATIONS`, `main`.

2. **Атомарная запись и права доступа**:
   - Запись `data/auth.json` и `.ui_secret` выполняется атомарно через временный файл в том же каталоге + `os.replace`.
   - На POSIX-системах (`os.name == "posix"`) выставлять права `0o600` (с безопасным игнорированием `OSError` на неподдерживаемых ФС).

3. **Класс `AuthManager`**:
   - Сигнатура конструктора:
     ```python
     class AuthManager:
         def __init__(
             self,
             *,
             auth_path: str | Path = DEFAULT_AUTH_PATH,
             secret_path: str | Path = DEFAULT_UI_SECRET_PATH,
             initial_password_path: str | Path = DEFAULT_INITIAL_PASSWORD_PATH,
             session_ttl: int = DEFAULT_SESSION_TTL,
             pbkdf2_iterations: int = PBKDF2_ITERATIONS,
         ) -> None:
     ```
   - Потокобезопасность через `threading.RLock`.
   - **`ensure_initialized(self) -> dict[str, bool]`**:
     - если `secret_path` отсутствует или пустой — генерирует 32 случайных байта (`secrets.token_hex(32)`) и атомарно записывает в `secret_path`; иначе загружает секрет;
     - если `auth_path` уже существует и валиден — загружает его;
     - если `auth_path` отсутствует, но существует непустой `initial_password_path` — читает пароль (`.strip("\r\n")`, без удаления значимых пробелов внутри, но проверяя, что строка не пуста), хэширует и сохраняет в `auth_path` (файл `.admin_initial_password` при этом не удаляется, чтобы администратор мог прочитать его при первой установке, как требует спецификация);
     - возвращает `{"secret_created": bool, "auth_initialized": bool, "password_configured": bool}`.
   - **`is_password_configured(self) -> bool`**: возвращает `True`, если в `auth_path` (или в памяти после загрузки) есть валидный хэш пароля.
   - **Формат `data/auth.json`**:
     ```json
     {
       "algorithm": "pbkdf2_hmac_sha256",
       "iterations": 200000,
       "salt": "<hex>",
       "hash": "<hex>",
       "session_version": 1,
       "updated_at": "2026-01-15T12:00:00Z"
     }
     ```
   - **`set_password(self, new_password: str) -> None`**:
     - валидирует `new_password` (должна быть `str`, длина от `MIN_PASSWORD_LENGTH` до `MAX_PASSWORD_LENGTH`, иначе `BadRequestError` с понятным сообщением на русском языке);
     - генерирует новую 16-байтную соль (`secrets.token_bytes(16)`), вычисляет `hashlib.pbkdf2_hmac("sha256", new_password.encode("utf-8"), salt, iterations)`;
     - инкрементирует `session_version` (если запись уже существовала, иначе `1`), чтобы инвалидировать все ранее выданные сессии;
     - атомарно сохраняет `data/auth.json`.
   - **`verify_password(self, password: str) -> bool`**:
     - если пароль не настроен или `password` не строка — возвращает `False`;
     - вычисляет PBKDF2-HMAC-SHA256 с сохранёнными `salt` и `iterations` и сравнивает через `hmac.compare_digest`.
   - **`change_password(self, current_password: str, new_password: str) -> None`**:
     - проверяет `current_password` через `verify_password`; при несовпадении бросает `UnauthorizedError("Неверный текущий пароль.", code="INVALID_PASSWORD")`;
     - вызывает `set_password(new_password)` (инвалидируя старые сессии).
   - **Подписанные cookie-сессии**:
     - `create_session_token(self, *, now_ts: int | None = None) -> tuple[str, dict[str, Any]]`:
       - гарантирует наличие секрета;
       - формирует payload `{"sub": "admin", "iat": now, "exp": now + session_ttl, "ver": session_version, "jti": secrets.token_hex(8)}`;
       - кодирует JSON в compact UTF-8 base64url (без `=`), вычисляет `hmac.new(secret_bytes, payload_b64.encode("ascii"), hashlib.sha256).digest()`, кодирует подпись в base64url;
       - возвращает `(f"{payload_b64}.{sig_b64}", session_meta)`.
     - `verify_session_token(self, token: str | None, *, now_ts: int | None = None) -> dict[str, Any]`:
       - при пустом/некорректном формате, неверной подписи (`hmac.compare_digest`), истёкшем `exp <= now`, либо `ver != current_session_version` бросает `UnauthorizedError` (`code="UNAUTHORIZED"` или `"SESSION_EXPIRED"`).
       - возвращает метаданные сессии (`sub`, `iat`, `exp`, `ver`, `jti`, `ttl_remaining`).
     - `login(self, password: str, *, now_ts: int | None = None) -> tuple[str, dict[str, Any]]`:
       - если `not self.verify_password(password)` — бросает `UnauthorizedError("Неверный пароль администратора.", code="INVALID_CREDENTIALS")`;
       - иначе возвращает `self.create_session_token(now_ts=now_ts)`.
     - `build_session_cookie(self, token: str) -> str`:
       - возвращает `f"{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={self._session_ttl}"`.
     - `build_logout_cookie(self) -> str`:
       - возвращает `f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"`.
     - `extract_session_token_from_cookie_header(self, cookie_header: str | None) -> str | None`:
       - корректно извлекает значение `mynet_session` из заголовка `Cookie` с несколькими куками (устойчиво к мусорным/нестандартным кукам).

4. **CLI (`python -m mynet.auth`)**:
   - Аргументы: `--auth-path`, `--secret-path`, `--initial-password-path`, `--set-password <PASS>` (или `--set-password-stdin` для безопасной передачи без утечки в `ps`), `--init` (просто выполнить `ensure_initialized()`).
   - Никогда не выводить пароль или секрет в stdout/stderr.

5. **Unit-тесты (`tests/test_auth.py`)**:
   - Автогенерация `.ui_secret` и подхват `.admin_initial_password` в `data/auth.json` (проверить, что в `data/auth.json` нет исходного пароля в открытом виде).
   - `login` с правильным и неправильным паролем.
   - Валидация токена, истечение срока (`now_ts >= exp`), подделка payload, подделка подписи, смена `.ui_secret`.
   - `change_password`: ошибка `401` при неверном текущем пароле, ошибка `400` при слишком коротком новом пароле, успешная смена пароля с автоматической инвалидацией старого токена (`session_version` вырос).
   - Проверка `build_session_cookie` (`HttpOnly`, `SameSite=Strict`, `Max-Age`), `build_logout_cookie`, `extract_session_token_from_cookie_header` (несколько кук, пустой заголовок, кавычки).
   - Проверка CLI (`--init`, `--set-password-stdin`).

## Критерии готовности и проверка (Verification)
- [x] Создан `mynet/auth.py` строго на stdlib Python 3.12.
- [x] Пароль хранится только как PBKDF2-HMAC-SHA256 с солью в `data/auth.json`; сессии подписаны `.ui_secret` и используют `HttpOnly; SameSite=Strict`.
- [x] Смена пароля инвалидирует все предыдущие сессии.
- [x] Все тесты в `tests/test_auth.py` проходят на 100%.
- Команда проверки: `python -m unittest tests.test_auth -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/auth.py` (создан)
  - `tests/test_auth.py` (создан)
- **Что сделано**:
  - Реализован модуль `mynet/auth.py` на stdlib Python 3.12 с константами `SESSION_COOKIE_NAME`, `PBKDF2_ALGORITHM`, `PBKDF2_ITERATIONS`, `MIN_PASSWORD_LENGTH`, `MAX_PASSWORD_LENGTH` и экспортом `__all__`.
  - Реализована атомарная запись (`tempfile.NamedTemporaryFile` в целевом каталоге + `os.replace`) с установкой прав `0o600` на POSIX.
  - Реализован потокобезопасный (`threading.RLock`) класс `AuthManager`: инициализация `.ui_secret` и хэширование `.admin_initial_password` в `data/auth.json` без удаления `.admin_initial_password`, PBKDF2-HMAC-SHA256 с 16-байтной солью и проверкой через `hmac.compare_digest`, инкремент `session_version` при смене пароля (инвалидация старых сессий), выпуск и валидация HMAC-SHA256 подписанных base64url cookie-токенов, генерация заголовков `Set-Cookie` (`HttpOnly; SameSite=Strict`) и устойчивый парсинг `Cookie`.
  - Реализован CLI `python -m mynet.auth` (`--init`, `--set-password`, `--set-password-stdin`, пути `--auth-path`, `--secret-path`, `--initial-password-path`) без вывода паролей и секретов.
  - Написаны unit-тесты в `tests/test_auth.py`, покрывающие инициализацию, хэширование, вход, валидацию/истечение/подделку/ротацию секрета, смену пароля с инвалидацией сессий, сборку/парсинг cookie и CLI.
- **Результат проверки**:
  - `python -m unittest tests.test_auth -v` — `Ran 8 tests in 0.610s — OK`.
  - `python -m mynet.auth --help` — код возврата `0`.
- **Проблемы / блокеры** *(если есть)*:
  - нет
