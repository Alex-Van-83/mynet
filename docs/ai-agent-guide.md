# Руководство для ИИ-агента (AI Agent Operations Guide)

Это подробное операционное руководство и полный справочник REST API **MyNet** для автономного управления сервером с помощью ИИ-агента. Общее описание проекта, требования, установку и руководство по Web-UI смотрите в [README.md](../README.md).

## Оглавление

- [Как подключить ИИ-агента](#как-подключить-ии-агента)
- [Строгие правила работы (DO / DO NOT)](#строгие-правила-работы-do--do-not)
- [Как отправлять запросы к REST API](#как-отправлять-запросы-к-rest-api)
- [Шпаргалка зависимостей: порядок создания и удаления](#шпаргалка-зависимостей-порядок-создания-и-удаления)
- [Пошаговые Playbook-сценарии](#пошаговые-playbook-сценарии)
- [Полный справочник REST API](#полный-справочник-rest-api)
- [Таблица кодов ошибок API и действия агента](#таблица-кодов-ошибок-api-и-действия-агента)
- [Чек-лист самопроверки перед ответом пользователю](#чек-лист-самопроверки-перед-ответом-пользователю)

---

## Как подключить ИИ-агента

После установки MyNet вы можете поручать управление сервером своему ИИ-агенту (с доступом к серверу по SSH или к VPN-сети). Достаточно написать агенту:

> *«Изучи руководство `docs/ai-agent-guide.md` и выполни задачу: ...»*

Ниже приведены однозначные правила, готовые шаблоны запросов, алгоритмы для типовых задач и полный справочник REST API.

---

## Строгие правила работы (DO / DO NOT)

Выполняй эти правила без исключений:

1. **ВСЕГДА управляй MyNet только через его REST API.** Любой `POST`/`PUT`/`PATCH`/`DELETE` автоматически валидирует данные, атомарно сохраняет `configs/settings.json` и применяет изменения в контейнере `amnezia-awg*`.
2. **НИКОГДА не редактируй `configs/settings.json` напрямую** при работающем контейнере `mynet`.
3. **НИКОГДА не выполняй изменяющие сетевые команды вручную** (`iptables`, `ip rule`, `ip route`, `ipset`, `awg`, `dnsmasq`) внутри `amnezia-awg*`.
4. **НИКОГДА не публикуй порт Web-UI (`8080`) на внешний интерфейс сервера** и не пересоздавай контейнер `mynet` с флагом `-p`.
5. **ВСЕГДА сначала делай `GET`**, чтобы узнать реальные `id` сущностей (клиентов, туннелей, таблиц, доменных групп, IP-списков, маршрутов) и текущие массивы элементов, прежде чем выполнять `POST`, `PUT`, `PATCH` или `DELETE`.
6. **ПОМНИ ПРО `PUT` И МАССИВЫ:** при обновлении через `PUT` любой переданный массив (`manual_domains`, `urls`, `manual_entries`, `interface_ids`, `domain_group_ids`, `client_ids`, `ipset_ids`) **полностью заменяет** старый массив. Чтобы **добавить** один элемент (например, один домен или один туннель), **ОБЯЗАТЕЛЬНО** сначала прочитай текущий массив через `GET`, добавь новый элемент в конец списка и отправь **весь объединённый массив** в `PUT`.
7. **НИКОГДА не выдумывай названия полей и `id`.**
   - Для ручного `id` у `domain-groups` и `ipsets` допустимы **только** строчные латинские буквы, цифры и подчёркивание длиной `1..20`: `^[a-z0-9_]{1,20}$`.
   - Если поле `id` не передавать при `POST`, сервер сгенерирует валидный `id` автоматически (`dg_*`, `set_*`).
   - У `interfaces`, `tables`, `routes` поле `id` всегда генерируется сервером (`if_*`, `tbl_*`, `route_*`).
8. **ПОСЛЕ КАЖДОГО ИЗМЕНЕНИЯ** проверяй:
   - HTTP-код ответа (`200` или `201`);
   - если в ответе есть поле `apply`, то `apply.ok == true` и пустой список ошибок `apply.errors`;
   - выполняй контрольный `GET`, чтобы убедиться, что состояние сохранено корректно.

---

## Как отправлять запросы к REST API

### Проверка состояния и первичная настройка пароля

Публичные эндпоинты (работают без авторизации): `GET /api/health`, `POST /api/auth/setup`, `POST /api/auth/login`. Все остальные `/api/*` требуют cookie `mynet_session`.

Перед первым логином можно проверить `GET /api/health`:
- если в ответе `"password_configured": true` — выполняйте вход через `POST /api/auth/login` с `{"password": "<ПАРОЛЬ>"}`;
- если `"password_configured": false` — задайте первичный пароль (от 4 до 256 символов) через `POST /api/auth/setup` с `{"password": "<ПАРОЛЬ>"}` (ответ сразу вернёт `Set-Cookie: mynet_session=...`) либо на сервере командой `bash /opt/mynet/setup-webui.sh --pass '<ПАРОЛЬ>'`.

### Способ А — локально на сервере по SSH (через Python внутри контейнера `mynet`)

> Внутри образа `mynet:latest` **нет `curl`**, но гарантированно есть **Python 3.12** со стандартной библиотекой (`urllib.request`, `http.cookiejar`, `json`, `os`). Передавайте пароль через переменную окружения `-e MYNET_PASS=...`, а не в тексте скрипта.

```bash
docker exec -i -e MYNET_PASS='<ПАРОЛЬ>' mynet python - <<'PY'
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

BASE = f"http://127.0.0.1:{os.environ.get('WEBUI_PORT', '8080')}"
PASSWORD = os.environ["MYNET_PASS"]

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def api(method, path, payload=None):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {"raw": raw}
        return exc.code, body


# 1. Авторизация (сохраняет cookie mynet_session в памяти)
status, login_resp = api("POST", "/api/auth/login", {"password": PASSWORD})
if status != 200:
    print(f"LOGIN ERROR HTTP {status}:", json.dumps(login_resp, ensure_ascii=False, indent=2))
    sys.exit(1)

# 2. Выполните нужный запрос (замените метод, путь и payload)
status, resp = api("GET", "/api/status")
print(f"HTTP {status}")
print(json.dumps(resp, ensure_ascii=False, indent=2))
PY
```

### Способ Б — с машины, подключённой к VPN (через `curl`)

Замените `<GATEWAY_IP>` на IP шлюза Amnezia (обычно `10.8.1.1`) и `<ПАРОЛЬ>` на пароль администратора:

```bash
# 1. Проверка доступности сервиса (публичный эндпоинт)
curl -sS "http://<GATEWAY_IP>:8080/api/health"

# 2. Вход и сохранение cookie mynet_session в файл
curl -sS -c /tmp/mynet.cookie \
  -H "Content-Type: application/json" \
  -X POST "http://<GATEWAY_IP>:8080/api/auth/login" \
  -d '{"password":"<ПАРОЛЬ>"}'

# 3. Последующие запросы (передавайте -b /tmp/mynet.cookie)
curl -sS -b /tmp/mynet.cookie "http://<GATEWAY_IP>:8080/api/status"

# Пример POST с JSON-телом
curl -sS -b /tmp/mynet.cookie \
  -H "Content-Type: application/json" \
  -X POST "http://<GATEWAY_IP>:8080/api/domain-groups" \
  -d '{"name":"Видео","manual_domains":["youtube.com","googlevideo.com"],"urls":[]}'
```

---

## Шпаргалка зависимостей: порядок создания и удаления

### Порядок СОЗДАНИЯ (строго сверху вниз)

1. **Ветка выхода (если трафик пойдёт через VPN-туннель)**:
   - Шаг A: создать туннель → `POST /api/interfaces` (получить `interface.id`, например `if_a1b2c3d4`).
   - Шаг B: создать таблицу балансировки с этим туннелем → `POST /api/tables` (получить `table.id`, например `tbl_11223344`).
2. **Ветка доменов (если маршрутизируем сайты по доменным именам)**:
   - Шаг A: проверить `GET /api/dns` и при необходимости включить DNS → `PUT /api/dns` с `{"enabled": true}`.
   - Шаг B: создать доменную группу → `POST /api/domain-groups` (получить `domain_group.id`, например `dg_55667788`).
   - Шаг C: создать **динамический** IP-список → `POST /api/ipsets` с `"mode": "dynamic"` и `"domain_group_ids": ["dg_55667788"]` (получить `ipset.id`, например `set_99aabbcc`).
3. **Ветка статических IP (если маршрутизируем IPv4/CIDR или внешний URL-список IP)**:
   - Создать **статический** IP-список → `POST /api/ipsets` с `"mode": "static"` и `urls` / `manual_entries` (получить `ipset.id`).
4. **Финальная склейка**:
   - Создать правило маршрутизации → `POST /api/routes`, указав `priority`, `client_ids` (`[]` = все клиенты), `ipset_ids` (`[]` = все IPv4), `action` (`"table"` | `"direct"` | `"drop"`) и `table_id` (только при `action: "table"`, иначе `null`).

### Порядок УДАЛЕНИЯ (строго обратный)

```text
1. routes (/api/routes/{id})
2. ipsets (/api/ipsets/{id})  и  tables (/api/tables/{id})
3. domain-groups (/api/domain-groups/{id})  и  interfaces (/api/interfaces/{id})
```

Если попытаться удалить объект, на который ссылается другая сущность (даже выключенный маршрут), API вернёт `409 Conflict` с `code: "ENTITY_IN_USE"` и массивом `details.used_by`.

---

## Пошаговые Playbook-сценарии

### Сценарий 1. Диагностика и обзор текущего состояния

1. Вызовите `GET /api/status` — проверьте `amnezia_reachable == true`, `last_apply.ok == true` и содержимое `warnings` (`interfaces` и `routes`).
2. Вызовите `GET /api/dashboard` — получите сводку `tunnels_summary` (`total`, `online`, `offline`, `disabled`), список туннелей, клиентов, системную нагрузку `system` и `recent_incidents`.
3. Для глубокой диагностики ядра внутри контейнера Amnezia вызовите `GET /api/diagnostics` (read-only снимок `awg`, `ip addr`, `ip rule`, `ip route`, `iptables`, `ipset`, `dnsmasq`).

---

### Сценарий 2. Добавить upstream-туннель

1. Получите от пользователя текст `.conf`-файла AmneziaWG или строку `vpn://...` и желаемое название туннеля.
2. Вызовите `POST /api/interfaces`:
   ```json
   {
     "name": "Сервер Нидерланды",
     "raw_config": "vpn://...",
     "ping_target": "1.1.1.1",
     "enabled": true
   }
   ```
   - `raw_config` принимает полный текст `.conf` (с переносами `\n`) или строку `vpn://...` (также поддерживаются алиасы `conf` и `vpn_uri`).
   - `ping_target` опционален (`null` = использовать глобальный `HEALTHCHECK_PING_TARGET`).
   - `enabled` опционален (по умолчанию `true`).
3. Проверьте HTTP `201`, `apply.ok == true` и запомните `interface.id` (формат `if_*`) и `interface.linux_iface` (`mynetN`).
4. Чтобы временно выключить или включить туннель без удаления, вызовите `PATCH /api/interfaces/{id}/toggle` с `{"enabled": false}` или `{"enabled": true}` (пустое тело `{}` инвертирует состояние).

---

### Сценарий 3. Создать таблицу балансировки или добавить в неё туннель

**Создать новую таблицу:**
1. Вызовите `GET /api/interfaces` и найдите нужные `id` туннелей.
2. Вызовите `POST /api/tables`:
   ```json
   {
     "name": "Европа",
     "interface_ids": ["if_a1b2c3d4", "if_e5f60718"]
   }
   ```
3. Проверьте HTTP `201`, `apply.ok == true` и сохраните `table.id`.

**Добавить туннель в существующую таблицу:**
1. Вызовите `GET /api/tables`, найдите нужную таблицу по `id` и скопируйте её текущий массив `interface_ids` и `name`.
2. Добавьте новый `interface_id` в конец массива (без дубликатов).
3. Вызовите `PUT /api/tables/{id}` с полным массивом:
   ```json
   {
     "name": "Европа",
     "interface_ids": ["if_a1b2c3d4", "if_e5f60718", "if_99887766"]
   }
   ```
4. Проверьте HTTP `200` и `apply.ok == true`.

---

### Сценарий 4. Направить сайты/домены через туннель, напрямую (`direct`) или заблокировать (`drop`)

Выполните строго 4 шага по порядку:

- **Шаг 1. Проверить и включить DNS-перехват:**
  1. Вызовите `GET /api/dns`.
  2. Если `dns.enabled == false`, включите DNS запросом `PUT /api/dns`:
     ```json
     {
       "enabled": true,
       "upstream_servers": ["1.1.1.1", "8.8.8.8"],
       "listen_port": 5353,
       "block_doh_canaries": true
     }
     ```
     *(Можно передать только `{"enabled": true}` — сервер сохранит остальные текущие поля `dns`.)*
  3. Убедитесь, что HTTP `200`, `apply.ok == true` и `status.running == true`.

- **Шаг 2. Создать доменную группу:**
  1. Вызовите `POST /api/domain-groups`:
     ```json
     {
       "id": "video_sites",
       "name": "Видеосервисы",
       "manual_domains": ["youtube.com", "googlevideo.com", "ytimg.com"],
       "urls": []
     }
     ```
     - Поле `id` опционально (если не передавать — сгенерируется `dg_*`; если задавать вручную — строго `^[a-z0-9_]{1,20}$`).
     - **Поддомены включаются автоматически**: запись `youtube.com` покрывает и `youtube.com`, и `*.youtube.com`.
     - Популярные префиксы `domain:`, `full:`, `*.` и комментарии `#` нормализуются автоматически; `regexp:`, `keyword:`, `include:` и IP-адреса запрещены.
  2. Проверьте HTTP `201` и запомните `domain_group.id`.

- **Шаг 3. Создать динамический IP-список:**
  1. Вызовите `POST /api/ipsets` с `mode: "dynamic"`:
     ```json
     {
       "id": "dyn_video",
       "name": "Динамический: Видеосервисы",
       "mode": "dynamic",
       "domain_group_ids": ["video_sites"],
       "dynamic_ttl": 86400
     }
     ```
     - Для `mode: "dynamic"` **НЕ передавайте** непустые `urls` или `manual_entries`.
     - `dynamic_ttl` — от `60` до `604800` секунд (по умолчанию `86400`).
  2. Проверьте HTTP `201`, `apply.ok == true` и запомните `ipset.id`.

- **Шаг 4. Создать правило маршрутизации:**
  1. Вызовите `GET /api/routes` (чтобы увидеть существующие приоритеты) и `GET /api/tables` (если `action: "table"`, чтобы узнать `table_id`).
  2. Выберите `priority`:
     - `0..100` — для блокировки (`action: "drop"`);
     - `110..999` — для точечных правил (`action: "table"` или `"direct"`), обязательно **меньше**, чем у существующих catch-all правил (`1000+`).
  3. Вызовите `POST /api/routes`:
     - **Через таблицу туннелей (`table`):**
       ```json
       {
         "name": "Видео через Европу",
         "priority": 120,
         "enabled": true,
         "client_ids": [],
         "ipset_ids": ["dyn_video"],
         "action": "table",
         "table_id": "tbl_11223344"
       }
       ```
     - **Напрямую (`direct`) или заблокировать (`drop`)** — поле `table_id` строго `null`:
       ```json
       {
         "name": "Блокировка рекламы",
         "priority": 20,
         "enabled": true,
         "client_ids": [],
         "ipset_ids": ["dyn_ads"],
         "action": "drop",
         "table_id": null
       }
       ```
  4. Проверьте HTTP `201` и `apply.ok == true`.

---

### Сценарий 5. Добавить или убрать домены в существующей доменной группе

> **Внимание:** `PUT /api/domain-groups/{id}` полностью заменяет переданные массивы `manual_domains` и `urls`.

1. Вызовите `GET /api/domain-groups` и найдите нужную группу по `id` или `name`.
2. Скопируйте текущие значения `name`, `manual_domains` и `urls`.
3. Добавьте новые домены в `manual_domains` (или удалите ненужные).
4. Вызовите `PUT /api/domain-groups/{id}` с полными списками:
   ```json
   {
     "name": "Видеосервисы",
     "manual_domains": ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"],
     "urls": []
   }
   ```
5. Проверьте HTTP `200` (сервер автоматически перегенерирует конфиг и мягко перезапустит `dnsmasq`, если `dns.enabled == true`).

---

### Сценарий 6. Маршрутизация по IP-адресам, CIDR-подсетям или внешнему URL-списку

1. Создайте статический IP-список через `POST /api/ipsets`:
   ```json
   {
     "id": "work_nets",
     "name": "Рабочие подсети",
     "mode": "static",
     "urls": ["https://example.com/ips.txt"],
     "manual_entries": ["203.0.113.10", "198.51.100.0/24"]
   }
   ```
   - Допустимы только `urls`, только `manual_entries` или оба источника сразу.
   - Для `mode: "static"` **НЕ передавайте** непустой `domain_group_ids`.
   - Проверьте HTTP `201` и `status.last_error == null` (если URL был задан).
2. Вызовите `GET /api/routes` (и `GET /api/tables` при `action: "table"`).
3. Создайте маршрут `POST /api/routes` с `"ipset_ids": ["work_nets"]` и подходящим `priority` (`110..999` для `table`/`direct`, `0..100` для `drop`).
4. Проверьте HTTP `201` и `apply.ok == true`.

---

### Сценарий 7. Настроить маршрут для конкретного клиента (устройства)

1. При необходимости (если клиент только что добавлен в Amnezia) вызовите `POST /api/clients/sync`.
2. Вызовите `GET /api/clients` и найдите нужного клиента по `name` или `ip`. Запомните его `id` (и убедитесь, что `present_in_amnezia == true`).
3. Вызовите `GET /api/routes` и `GET /api/tables` (если нужен `table_id`).
4. Создайте маршрут через `POST /api/routes`, указав `client_ids: ["<client_id>"]` (можно несколько клиентов; `ipset_ids: []` означает весь трафик этого клиента):
   ```json
   {
     "name": "Весь трафик ноутбука через Европу",
     "priority": 150,
     "enabled": true,
     "client_ids": ["client_id_from_get"],
     "ipset_ids": [],
     "action": "table",
     "table_id": "tbl_11223344"
   }
   ```
5. Проверьте HTTP `201` и `apply.ok == true`.

---

### Сценарий 8. Обновить внешние списки, сбросить динамический кэш или переприменить правила

- Обновить внешние URL-списки доменной группы: `POST /api/domain-groups/{id}/refresh`.
- Обновить внешние URL-списки **статического** IP-списка: `POST /api/ipsets/{id}/refresh` *(работает только для `mode: "static"`)*.
- Очистить накопленные в ядре IP у **динамического** IP-списка: `POST /api/ipsets/{id}/flush` *(работает только для `mode: "dynamic"`)*.
- Принудительно переприменить всю сетевую конфигурацию в Amnezia: `POST /api/apply` (проверить `ok == true` и `apply.ok == true`).

---

### Сценарий 9. Безопасно удалить маршрут, IP-список, доменную группу, таблицу или туннель

1. Перед удалением проверьте зависимости через `GET` (или ориентируйтесь на ответ `409 Conflict` с `code: "ENTITY_IN_USE"` и полем `details.used_by`).
2. Удаляйте строго в обратном порядке:
   - чтобы удалить **туннель**: уберите его из всех таблиц (`PUT /api/tables/{id}`) или удалите таблицы (`DELETE /api/tables/{id}`, предварительно удалив/изменив зависимые `routes`), затем `DELETE /api/interfaces/{id}`;
   - чтобы удалить **таблицу**: удалите или переключите все ссылающиеся на неё маршруты (`DELETE /api/routes/{id}` или `PUT /api/routes/{id}`), затем `DELETE /api/tables/{id}`;
   - чтобы удалить **IP-список**: уберите его из всех маршрутов (`PUT /api/routes/{id}`) или удалите маршруты, затем `DELETE /api/ipsets/{id}`;
   - чтобы удалить **доменную группу**: уберите её из всех динамических IP-списков (`PUT /api/ipsets/{id}`) или удалите эти IP-списки, затем `DELETE /api/domain-groups/{id}`.
3. После удаления проверьте HTTP `200`, `ok == true` и `apply.ok == true` (если поле `apply` присутствует).

---

### Сценарий 10. Посмотреть статистику трафика и инциденты

- Текущее состояние и скорость всех туннелей: `GET /api/metrics/tunnels`.
- Дерево «Таблица → Туннели» с трафиком за период: `GET /api/metrics/tunnels-tree?days=30` (можно фильтровать по `client_ids` и `direction_ids`).
- Трафик и онлайн-статус клиентов за период: `GET /api/metrics/clients?days=30`.
- 3D-матрица «Клиент × Маршрут» за период: `GET /api/metrics/client-routes?days=30` (опционально `client_ids`, `direction_ids`).
- История метрик и журнал инцидентов:
  - падения туннелей: `GET /api/metrics/history?type=incidents&days=30&limit=100`;
  - детальная история туннеля: `GET /api/metrics/history?type=tunnels&hours=24&entity_id=if_a1b2c3d4`;
  - трафик по туннелям или таблицам: `GET /api/metrics/history?type=tunnels_traffic&group_by=tunnel&days=7`;
  - история 3D-матрицы: `GET /api/metrics/history?type=client_routes&group_by=route&days=7`;
  - суточные итоги: `GET /api/metrics/history?type=daily&entity_type=client&days=30`.

---

## Полный справочник REST API

Все ответы возвращаются в JSON (`UTF-8`). Максимальный размер JSON-тела запроса — `2 МБ`.
Все эндпоинты, кроме трёх явно помеченных **(публичный)**, требуют валидную cookie `mynet_session`.

### 1. Публичные эндпоинты и авторизация

| Метод | Путь | Авторизация | Тело запроса / параметры и назначение |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Публичный | Проверка готовности: возвращает `status`, `service`, `password_configured`. |
| `POST` | `/api/auth/setup` | Публичный | Первичная установка пароля (1 раз, если `password_configured: false`). Тело: `{"password": "..."}` (4..256 символов). Выдаёт `Set-Cookie`. |
| `POST` | `/api/auth/login` | Публичный | Вход администратора. Тело: `{"password": "..."}`. Выдаёт `Set-Cookie: mynet_session=...`. |
| `POST` | `/api/auth/logout` | Cookie | Выход: очищает cookie `mynet_session`. |
| `GET` | `/api/auth/me` | Cookie | Проверка текущей сессии: возвращает `authenticated` и метаданные `session`. |
| `POST` | `/api/auth/password` | Cookie | Смена пароля (аннулирует старые сессии и выдаёт новую cookie). Тело: `{"current_password": "...", "new_password": "..."}`. |

### 2. Мониторинг и метрики

| Метод | Путь | Query-параметры и назначение |
| :--- | :--- | :--- |
| `GET` | `/api/dashboard` | Сводка: `tunnels`, `tunnels_summary`, `routes`, `clients`, `system`, `outages_24h`, `total_outages_24h`, `recent_incidents`. |
| `GET` | `/api/metrics/tunnels` | Текущий срез состояния, скорости, RTT, потерь и handshake всех туннелей. |
| `GET` | `/api/metrics/tunnels-tree` | Дерево «Таблица → Туннели». Параметры: `days` (`1..90`, дефолт `30`), `client_id` / `client_ids`, `direction_id` / `direction_ids` (через запятую или повторением). |
| `GET` | `/api/metrics/clients` | Срез клиентов и их суммарного трафика. Параметры: `days` (`1..90`, дефолт `30`). |
| `GET` | `/api/metrics/routes` | Текущий срез счётчиков трафика по маршрутам/направлениям. |
| `GET` | `/api/metrics/client-routes` | 3D-матрица трафика «Клиент × Маршрут». Параметры: `days` (`1..90`, дефолт `30`), `client_id` / `client_ids`, `direction_id` / `direction_ids`. |
| `GET` | `/api/metrics/system` | Текущие системные метрики сервера (CPU, RAM, conntrack, uptime). |
| `GET` | `/api/metrics/history` | Временные ряды и инциденты. Обязательный смысл задаёт `type` (дефолт `tunnels`):<br>• `tunnels`, `clients`, `routes`: `hours` (`1..240`, дефолт `24`), `entity_id` (опц.);<br>• `system`: `hours` (`1..240`, дефолт `24`);<br>• `tunnels_traffic`: `group_by` (`tunnel` \| `table`, дефолт `tunnel`), `granularity` (`auto` \| `raw` \| `hourly` \| `daily`), `hours` (`1..2160`) или `days` (`1..90`), `client_id`/`client_ids`, `direction_id`/`direction_ids`;<br>• `client_routes`: `group_by` (`route` \| `client` \| `interface`, дефолт `route`), `granularity` (`auto` \| `raw` \| `hourly` \| `daily`), `hours` (`1..2160`) или `days` (`1..90`), `client_id`/`client_ids`, `direction_id`/`direction_ids`, `interface_id`/`interface_ids`, `entity_id`;<br>• `daily`: `days` (`1..90`, дефолт `30`), `entity_type` (`tunnel` \| `client` \| `route`), `entity_id`;<br>• `incidents`: `limit` (`1..1000`, дефолт `200`), `days` (`1..90`) или `hours` (`1..240`), `entity_id`. |

### 3. Клиенты Amnezia

| Метод | Путь | Параметры и назначение |
| :--- | :--- | :--- |
| `GET` | `/api/clients` | Список всех синхронизированных клиентов с live-метриками и трафиком. Параметр: `days` (`1..90`, дефолт `30`). |
| `POST` | `/api/clients/sync` | Синхронизация параметров Amnezia и списка клиентов из контейнера `amnezia-awg*`. При изменении топологии автоматически переприменяет маршрутизацию. |

### 4. Upstream-туннели (`interfaces`)

| Метод | Путь | Тело запроса и назначение |
| :--- | :--- | :--- |
| `GET` | `/api/interfaces` | Список туннелей с live-статусом, метриками и `warnings` (секретные ключи замаскированы). |
| `POST` | `/api/interfaces` | Создать туннель (`201`). Тело: `name`, `raw_config` (или `conf` / `vpn_uri`, либо `protocol` + `config`), опционально `ping_target`, `enabled` (дефолт `true`). |
| `PUT` | `/api/interfaces/{id}` | Обновить туннель (`200`). При передаче `config` непереданные `private_key`/`preshared_key` сохраняются; можно также передать новый `raw_config`. |
| `PATCH` | `/api/interfaces/{id}/toggle` | Включить/выключить туннель. Тело: `{"enabled": true|false}` или `{}` (инверсия). |
| `DELETE` | `/api/interfaces/{id}` | Удалить туннель (`409 ENTITY_IN_USE`, если используется в таблицах). |

### 5. Таблицы балансировки (`tables`)

| Метод | Путь | Тело запроса и назначение |
| :--- | :--- | :--- |
| `GET` | `/api/tables` | Список таблиц с развёрнутым составом `interfaces`, `online_count` и `kill_switch_active`. |
| `POST` | `/api/tables` | Создать таблицу (`201`). Тело: `{"name": "...", "interface_ids": ["if_..."]}` (непустой список без дубликатов). |
| `PUT` | `/api/tables/{id}` | Обновить таблицу (`200`). Тело: `name`, `interface_ids` (переданный массив полностью заменяет старый). |
| `DELETE` | `/api/tables/{id}` | Удалить таблицу (`409 ENTITY_IN_USE`, если используется в маршрутах). |

### 6. Доменные группы (`domain-groups`) и DNS-перехват (`dns`)

| Метод | Путь | Тело запроса и назначение |
| :--- | :--- | :--- |
| `GET` | `/api/domain-groups` | Список доменных групп со статусами синхронизации и флагом `dns_enabled`. |
| `POST` | `/api/domain-groups` | Создать доменную группу (`201`). Тело: `name`, `manual_domains` (массив), `urls` (массив), опционально `id` (`^[a-z0-9_]{1,20}$`). Хотя бы один домен или URL обязателен. |
| `PUT` | `/api/domain-groups/{id}` | Обновить доменную группу (`200`). Переданные массивы `manual_domains` / `urls` полностью заменяют старые. |
| `POST` | `/api/domain-groups/{id}/refresh` | Принудительно перекачать внешние URL-списки группы и обновить `dnsmasq` (если DNS включён). |
| `DELETE` | `/api/domain-groups/{id}` | Удалить доменную группу (`409 ENTITY_IN_USE`, если используется в `ipsets`). |
| `GET` | `/api/dns` | Получить настройки `dns` и live-статус процесса `dnsmasq` (`running`, `pid`, `bound_domains_count`, `dynamic_ipsets_count`, `last_error`). |
| `PUT` | `/api/dns` | Обновить настройки DNS и применить их в Amnezia (`200`). Поля: `enabled` (`bool`), `upstream_servers` (список IPv4, дефолт `["1.1.1.1", "8.8.8.8"]`), `listen_port` (`1024..65535`, дефолт `5353`), `block_doh_canaries` (`bool`, дефолт `true`). Непереданные поля сохраняются. |

### 7. IP-списки (`ipsets`)

| Метод | Путь | Тело запроса и назначение |
| :--- | :--- | :--- |
| `GET` | `/api/ipsets` | Список всех IP-списков со статусами, `maxelem` и живым числом записей в ядре для динамических списков. |
| `POST` | `/api/ipsets` | Создать IP-список (`201`). Общие поля: `name`, `mode` (`"static"` \| `"dynamic"`, дефолт `"static"`), опционально `id` (`^[a-z0-9_]{1,20}$`).<br>• Для `static`: `urls` и/или `manual_entries` (непустые).<br>• Для `dynamic`: `domain_group_ids` (непустой), `dynamic_ttl` (`60..604800`, дефолт `86400`). |
| `PUT` | `/api/ipsets/{id}` | Обновить IP-список (`200`). Переданные массивы полностью заменяют старые. |
| `POST` | `/api/ipsets/{id}/refresh` | Скачать внешние URL и атомарно обновить `ipset` в ядре (только `mode: "static"`). |
| `POST` | `/api/ipsets/{id}/flush` | Очистить накопленные IP в ядре Linux (только `mode: "dynamic"`). |
| `DELETE` | `/api/ipsets/{id}` | Удалить IP-список (`409 ENTITY_IN_USE`, если используется в маршрутах). |

### 8. Правила маршрутизации (`routes`)

| Метод | Путь | Тело запроса и назначение |
| :--- | :--- | :--- |
| `GET` | `/api/routes` | Список маршрутов, отсортированный по `(priority, id)`, с полем `warnings`. |
| `POST` | `/api/routes` | Создать маршрут (`201`). Тело: `name`, `priority` (число `>= 0`, до 2 знаков после запятой), `action` (`"table"` \| `"direct"` \| `"drop"`), `table_id` (строка при `"table"`, иначе `null`), `client_ids` (`[]` = все клиенты), `ipset_ids` (`[]` = все IPv4), `enabled` (дефолт `true`). |
| `PUT` | `/api/routes/{id}` | Обновить маршрут (`200`). Переданные массивы `client_ids` / `ipset_ids` полностью заменяют старые. |
| `PATCH` | `/api/routes/{id}/toggle` | Включить/выключить маршрут. Тело: `{"enabled": true|false}` или `{}` (инверсия). |
| `DELETE` | `/api/routes/{id}` | Удалить маршрут (`200`). |

### 9. Система и диагностика

| Метод | Путь | Назначение |
| :--- | :--- | :--- |
| `GET` | `/api/status` | Параметры `amnezia`, флаг `amnezia_reachable`, результат `last_apply`, значения `env` и все активные `warnings`. |
| `POST` | `/api/apply` | Полное идемпотентное переприменение всех интерфейсов, `ipset`, `dnsmasq`, `ip rule`, `ip route` и `iptables`. |
| `GET` | `/api/diagnostics` | Read-only диагностика контейнера Amnezia (туннели, маршруты, правила ядра, `iptables`, `ipset`, `dnsmasq`). |

---

## Таблица кодов ошибок API и действия агента

Любая ошибка API возвращается в едином формате: `{"error": "<описание>", "code": "<КОД>", "details": {...}}`.

| HTTP | Код (`code`) | Причина и что должен сделать ИИ-агент |
| :--- | :--- | :--- |
| `401` | `UNAUTHORIZED` / `SESSION_EXPIRED` | Нет cookie `mynet_session`, истёк срок или сменился пароль. Повторно выполните `POST /api/auth/login` и повторите запрос. |
| `401` | `PASSWORD_NOT_CONFIGURED` | Пароль ещё не задан. Задайте его через `POST /api/auth/setup` или `bash setup-webui.sh --pass '<ПАРОЛЬ>'`. |
| `400` | `SUBNET_CONFLICT` | Внутренний адрес upstream-туннеля пересекается с локальной подсетью входного Amnezia (часто `10.8.1.0/24`). Не пытайтесь «обогнуть» ошибку — сообщите пользователю и предложите сменить VPN-подсеть в приложении Amnezia на одном из серверов (например, на `10.8.2.0/24`). |
| `400` | `AWG2_INCOMPATIBLE_CONTAINER` | Входной контейнер `amnezia-awg` (v1) не поддерживает параметры AmneziaWG v2. Сообщите пользователю и предложите обновить протокол входного сервера до AmneziaWG v2 (`amnezia-awg2`). |
| `400` | `INVALID_IPSET_ID` / `INVALID_DOMAIN_GROUP_ID` | Некорректный `id`. Используйте строго `^[a-z0-9_]{1,20}$` (например, `my_sites`) или вообще не передавайте `id`, чтобы сервер сгенерировал его сам. |
| `400` | `INVALID_IPSET_MODE` / `UNEXPECTED_STATIC_SOURCES` / `UNEXPECTED_DOMAIN_GROUPS` | Смешаны поля `static` и `dynamic` либо вызван `/refresh` для `dynamic` / `/flush` для `static`. Для `static` передавайте только `urls`/`manual_entries`, для `dynamic` — только `domain_group_ids` и `dynamic_ttl`. |
| `400` | `UNEXPECTED_TABLE_ID` / `UNKNOWN_TABLE` | При `action: "table"` обязателен существующий `table_id` (узнайте через `GET /api/tables`). При `action: "direct"` или `"drop"` передавайте `"table_id": null` (или не передавайте это поле). |
| `400` | `INVALID_PRIORITY` | Приоритет маршрута должен быть неотрицательным числом с точностью не более 2 знаков после запятой (например, `120` или `120.5`). |
| `400` | `INVALID_DOMAIN_ENTRY` / `INVALID_IPV4_ENTRY` / `EMPTY_DOMAIN_GROUP_SOURCES` / `EMPTY_IPSET_SOURCES` | Некорректный домен/IPv4 либо пустые источники. Проверьте синтаксис (для доменов запрещены `regexp:`, `keyword:`, `include:` и IP-адреса; для IP-списков поддерживаются только IPv4/CIDR). |
| `409` | `ENTITY_IN_USE` | Сущность используется другими объектами. Прочитайте `details.used_by` (и `details.used_by_names`), сначала удалите или отредактируйте ссылающиеся сущности, затем повторите `DELETE`. |
| `409` | `DUPLICATE_ID` | Сущность с таким `id` уже существует. Выберите другой `id` или обновите существующую запись через `PUT`. |
| `409` | `MAX_INTERFACES_REACHED` | Достигнут лимит 99 туннелей (`mynet0`..`mynet98`). Удалите неиспользуемые туннели. |

---

## Чек-лист самопроверки перед ответом пользователю

Перед тем как сообщить пользователю о выполнении задачи, проверь все пункты:

- [ ] Каждый изменяющий запрос вернул HTTP `200` или `201`, а в ответе `apply.ok == true` (если поле `apply` присутствует).
- [ ] Вызван `GET /api/status`: `amnezia_reachable == true`, `last_apply.ok == true`, нет новых неожиданных `warnings`.
- [ ] Вызван контрольный `GET` по созданной или изменённой сущности — в конфигурации действительно сохранились нужные `id`, списки элементов и `enabled: true`.
- [ ] Если включался DNS-перехват или добавлялись/менялись домены — напомни пользователю, что на клиентском устройстве нужно **сбросить кэш DNS** (или переподключить VPN) и убедиться, что в браузере/ОС **отключён сторонний DoH (DNS-over-HTTPS)**, чтобы динамический `ipset` начал наполняться при первом обращении к сайту.
