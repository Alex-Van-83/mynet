# Задача 1_2_1: Парсер `.conf` и `vpn://...` (AmneziaWG v1/v2), проверка совместимости и генератор `mynetN.conf`

- **Спринт**: `1` (Ядро конфигурации, парсер AWG и синхронизация с Amnezia)
- **Ветка задачи**: `1_2`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `1_1_1`

## Контекст и цель
Реализовать автономный модуль `mynet/awg_config.py` (на чистой стандартной библиотеке Python 3.12: `base64`, `zlib`, `struct`, `json`, `ipaddress`, `re`) для:
1. Декодирования строк `vpn://...` приложения AmneziaVPN и парсинга текстовых файлов `.conf` протоколов AmneziaWG v1 и AmneziaWG v2.
2. Очистки IPv6-записей из `Address`, `AllowedIPs` и `Endpoint`, принудительной установки `PersistentKeepalive = 25` (если отсутствует или `0`).
3. Проверки совместимости возможностей AWG v2 с контейнером входного сервера (`amnezia-awg` v1 vs `amnezia-awg2`).
4. Генерации чистого конфигурационного файла для низкоуровневой утилиты `awg setconf mynetN <tmp.conf>` (без `awg-quick`-полей `Address`/`DNS`/`MTU`, со строгим `AllowedIPs = 0.0.0.0/0` и без записи пустых опциональных параметров).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/awg_config.py` — декодер `vpn://...`, парсер `.conf`, проверка совместимости AWG v1/v2 и рендер конфига для `awg setconf`.
- `tests/test_awg_config.py` — полный набор unit-тестов парсера и генератора.

### Файлы только для чтения (контекст):
- `docs/specification.md` — разделы 1, 4.1, 5 (п.1, п.5), 9, 10.
- `mynet/constants.py` — константы `FORCED_PERSISTENT_KEEPALIVE`, `DEFAULT_AWG_MTU`, `PROTOCOLS`, `ALL_AWG_PARAM_KEYS` и исключение `BadRequestError`.

## Что нужно сделать (ТЗ)

1. **Декодирование `vpn://...` — функция `decode_vpn_uri(vpn_uri: str) -> dict[str, Any]`**:
   - Проверять префикс `vpn://` (без учёта ведущих/хвостовых пробелов).
   - Декодировать Base64URL-часть после `vpn://` (поддержать отсутствие паддинга `=`, замену `-`/`_` и стандартный Base64).
   - Поддержать оба варианта упаковки payload в Amnezia:
     1. Формат Qt `qCompress`: первые 4 байта — big-endian `uint32` размер распакованных данных (`struct.unpack(">I", raw[:4])`), далее `zlib.decompress(raw[4:])`.
     2. Прямой `zlib.decompress(raw)` либо несжатый UTF-8 JSON (фоллбэк).
   - Декодировать UTF-8 JSON в `dict` (при любой ошибке сжатия/JSON/структуры выбрасывать `BadRequestError(..., code="INVALID_AWG_CONFIG")` с понятным сообщением на русском языке).
   - Поддержать извлечение конфигурации AWG из JSON-структуры Amnezia (вспомогательная функция или внутри `parse_awg_config`):
     - стандартная структура Amnezia: `payload["containers"]` -> элемент, содержащий блок `"awg"` (или `"amnezia-awg"`, `"amnezia-awg2"`, `"wireguard"`), внутри которого поле `"last_config"` (строка JSON или `dict`), содержащее текстовое поле `"config"` (INI-текст `.conf`) и/или поля `Jc`, `Jmin`, `Jmax`, `S1`..`S4`, `H1`..`H4`, `I1`..`I5`, `client_priv_key`, `server_pub_key`, `psk_key`, `client_ip`, `hostName`, `port`, `mtu` (при наличии `hostName`/`port` в JSON или внешнего `payload["hostName"]` подставлять их, если в текстовом `"config"` отсутствует `Endpoint`);
     - также поддержать упрощённый JSON с верхнеуровневым полем `"config"` (строка INI).

2. **Парсинг `.conf` и `vpn://...` — функция `parse_awg_config(raw_input: str, *, container_name: str | None = None) -> tuple[str, dict[str, Any]]`**:
   - Если `raw_input.strip()` начинается с `vpn://` (регистронезависимо), распаковать через `decode_vpn_uri` и разобрать извлечённый конфиг; иначе разбирать `raw_input` как текст `.conf` с секциями `[Interface]` и `[Peer]` (ключи в секциях регистронезависимы, комментарии `#` и `;` на отдельных строках игнорируются; осторожно: base64-ключи оканчиваются на `=`, поэтому делить строку строго по первому символу `=`, `line.split("=", 1)`!).
   - Правила извлечения и валидации полей:
     - `address`: из поля `Address` секции `[Interface]` (может содержать список через запятую, например `10.9.0.2/32, fd00::2/128`). Отфильтровать и проигнорировать любые IPv6-адреса/подсети. Взять первый валидный IPv4-адрес/интерфейс (`ipaddress.IPv4Interface`): если маска не указана (`10.9.0.2`), нормализовать к `/32` (`"10.9.0.2/32"`), иначе сохранить указанный префикс (`str(ipv4_iface)`, например `"10.9.0.2/32"` или `"10.9.0.2/24"`). Если валидного IPv4 в `Address` нет вообще — выбросить `BadRequestError(..., code="INVALID_AWG_CONFIG")`.
     - `private_key` (`[Interface] PrivateKey`) и `public_key` (`[Peer] PublicKey`): обязательные валидные 32-байтные ключи WireGuard в Base64 (после `base64.b64decode(..., validate=True)` ровно 32 байта).
     - `preshared_key` (`[Peer] PresharedKey`): опционален; если задан и непуст — проверить, что это валидный 32-байтный Base64, иначе `""`.
     - `endpoint_host` и `endpoint_port` (`[Peer] Endpoint`): разобрать `host:port`. Если `host` является IPv6-литералом (например, `[2001:db8::1]:51820`) — выбросить `BadRequestError(..., code="IPV6_ENDPOINT_UNSUPPORTED")` с сообщением, что поддерживаются только IPv4 и доменные имена. Проверить `1 <= endpoint_port <= 65535` и валидность `endpoint_host` (валидный IPv4 или корректное доменное имя без пробелов/управляющих символов).
     - `persistent_keepalive` (`[Peer] PersistentKeepalive`): если отсутствует или `== 0`, принудительно установить `FORCED_PERSISTENT_KEEPALIVE` (`25`); если отрицательное или не целое — `BadRequestError`.
     - `mtu` (`[Interface] MTU`): если отсутствует — `DEFAULT_AWG_MTU` (`1280`); если задано — целое число `576 <= mtu <= 9000`.
     - `AllowedIPs` и `DNS` из исходного конфига не переносятся в конфиг пира как ограничения (IPv6 в них игнорируется, переменные вроде `$PRIMARY_DNS` в `DNS` не вызывают ошибки).
     - `awg_params`: словарь со всеми ключами строго по схеме раздела 9 `docs/specification.md`:
       - целочисленные `jc`, `jmin`, `jmax`, `s1`, `s2`, `s3`, `s4` (по умолчанию `0`, неотрицательные `int`; если заданы `jmin` и `jmax` > 0 и `jmin > jmax` — `BadRequestError`);
       - строковые `h1`, `h2`, `h3`, `h4` (по умолчанию `""`; если заданы — допускается либо неотрицательное целое число в виде строки `"100001"`, либо диапазон `"min-max"` из двух неотрицательных целых с `min <= max`, например `"100000-200000"`; иначе `BadRequestError`);
       - строковые `i1`, `i2`, `i3`, `i4`, `i5` (по умолчанию `""`, строки тегов обфускации AWG v2 без переносов строк).
   - **Определение версии протокола (`protocol: "awg1" | "awg2"`)** и функция `uses_awg2_features(awg_params: Mapping[str, Any]) -> bool`:
     - возвращает `True` (`protocol = "awg2"`), если `s3 > 0` или `s4 > 0`, либо хотя бы одно из `i1`..`i5` непустое, либо хотя бы одно из `h1`..`h4` содержит диапазон `"min-max"` (символ `-`);
     - иначе возвращает `False` (`protocol = "awg1"`).
   - **Проверка совместимости с контейнером входного сервера — функция `validate_container_compatibility(protocol: str, awg_params: Mapping[str, Any], container_name: str | None) -> None`** (вызывается также внутри `parse_awg_config`, если передан `container_name`):
     - если `container_name == "amnezia-awg"` (контейнер AWG v1) и (`protocol == "awg2"` или `uses_awg2_features(awg_params)`): выбросить `BadRequestError(..., code="AWG2_INCOMPATIBLE_CONTAINER")` с понятным сообщением о том, что входной контейнер `amnezia-awg` (v1) не поддерживает параметры AmneziaWG v2 (`S3`/`S4`, `I1`–`I5`, диапазоны `H1`–`H4`) и требуется `amnezia-awg2`.

3. **Генератор конфига для `awg setconf` — функция `render_awg_conf(config: Mapping[str, Any], *, resolved_endpoint_ip: str | None = None) -> str`**:
   - Формирует текст временного `mynetN.conf` специально для низкоуровневой команды `awg setconf mynetN <tmp.conf>`:
     - **ВАЖНО**: в секцию `[Interface]` **НЕ** записываются поля `Address`, `MTU` и `DNS` (утилита `awg setconf` их не понимает, адрес и MTU назначаются через `ip addr` / `ip link`).
     - В `[Interface]` записываются:
       - `PrivateKey = <private_key>`
       - параметры обфускации `Jc`, `Jmin`, `Jmax`, `S1`, `S2`: записываются, если соответствующее значение `> 0` (или если `jc > 0`, записываются `Jc`, `Jmin`, `Jmax`, `S1`, `S2`);
       - `S3`, `S4`: записываются **только** если их значение `> 0` (пустые / нулевые `s3`, `s4` не выписываются);
       - `H1`, `H2`, `H3`, `H4`: записываются **только** если строка непустая;
       - `I1`..`I5`: записываются **только** если строка непустая (пустые строки `I1 = ` категорически не допускаются).
     - В `[Peer]` записываются:
       - `PublicKey = <public_key>`
       - `PresharedKey = <preshared_key>` — **только** если `preshared_key` непустой;
       - `Endpoint = <host_or_resolved>:<endpoint_port>` (если `resolved_endpoint_ip` передан — используется он, иначе `config["endpoint_host"]`; если хост — домен или IPv4, без квадратных скобок);
       - `AllowedIPs = 0.0.0.0/0` — строго всегда;
       - `PersistentKeepalive = <val>` (если в `config` вдруг `<= 0` или отсутствует — подставляется `25`).

4. **Написать исчерпывающие unit-тесты в `tests/test_awg_config.py`**:
   - разбор эталонного `.conf` AWG v1 и AWG v2 (с `S3`/`S4`, `I1`–`I5`, диапазонами `H1 = 100000-200000`, base64-ключами с `=`);
   - упаковка и распаковка `vpn://...` (с 4-байтным `qCompress` заголовком + `zlib` + JSON `containers[0].awg.last_config` с `$PRIMARY_DNS`);
   - фильтрация IPv6 в `Address = fd00::2/128, 10.9.0.2/32` и `AllowedIPs = 0.0.0.0/0, ::/0`, отказ при чисто IPv6 `Address` или IPv6 `Endpoint`;
   - принудительный `PersistentKeepalive = 25` при отсутствии или `0`, сохранение ненулевого значения (например, `15`);
   - проверка `validate_container_compatibility`: `awg2`-конфиг проходит для `"amnezia-awg2"` и `None`, но выбрасывает `BadRequestError` (`code="AWG2_INCOMPATIBLE_CONTAINER"`) для `"amnezia-awg"`; `awg1`-конфиг проходит для обоих;
   - проверка `render_awg_conf`: отсутствие `Address`/`MTU`/`DNS`, отсутствие пустых `PresharedKey`, `S3`, `S4`, `I1`–`I5`, наличие `AllowedIPs = 0.0.0.0/0` и подстановка `resolved_endpoint_ip`.

## Критерии готовности и проверка (Verification)
- [x] Используется строго стандартная библиотека Python 3.12.
- [x] Структура возвращаемого `config` полностью совпадает со схемой раздела 9 `docs/specification.md`.
- [x] `render_awg_conf` генерирует валидный для `awg setconf` файл без пустых опциональных ключей и без `Address`/`MTU`/`DNS`.
- [x] Все unit-тесты в `tests/test_awg_config.py` проходят успешно.
- Команда проверки: `python -m unittest tests/test_awg_config.py -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/awg_config.py` (создан)
  - `tests/test_awg_config.py` (создан)
  - `tasks/task-1_2_1.md` (обновлены статус и отчёт)
- **Что сделано**:
  - Реализована функция `decode_vpn_uri(vpn_uri)` с поддержкой Base64URL/Base64 (с паддингом и без), распаковкой Qt `qCompress` (4-байтный big-endian `uint32` размер + `zlib`), прямого `zlib`-потока и несжатого UTF-8 JSON с ограничением размера распакованных данных и генерацией `BadRequestError(code="INVALID_AWG_CONFIG")`.
  - Реализована функция `parse_awg_config(raw_input, *, container_name=None)` для парсинга `.conf` и `vpn://...` (включая `containers[*].awg/amnezia-awg/amnezia-awg2/wireguard.last_config` как строку JSON или `dict`, подстановку `hostName`/`port` при отсутствии `Endpoint`, упрощённый JSON с верхнеуровневым `config` и структурированные поля JSON).
  - Реализована фильтрация IPv6 из `Address`/`AllowedIPs`, нормализация IPv4-интерфейса (`/32` по умолчанию), строгая проверка 32-байтных Base64 ключей WireGuard, проверка `Endpoint` с кодом `IPV6_ENDPOINT_UNSUPPORTED` для IPv6-хостов, принудительная установка `PersistentKeepalive = 25` при отсутствии или `0`, валидация `MTU` (`576..9000`) и всех 16 параметров `awg_params` по схеме раздела 9 `docs/specification.md`.
  - Реализованы функции `uses_awg2_features(awg_params)` и `validate_container_compatibility(protocol, awg_params, container_name)` (отклонение параметров AWG v2 для контейнера `amnezia-awg` с `BadRequestError(code="AWG2_INCOMPATIBLE_CONTAINER")`).
  - Реализован генератор `render_awg_conf(config, *, resolved_endpoint_ip=None)` для `awg setconf` (без `Address`/`MTU`/`DNS`, со строгим `AllowedIPs = 0.0.0.0/0`, подстановкой `resolved_endpoint_ip` и пропуском пустых/нулевых опциональных полей `PresharedKey`, `S3`, `S4`, `H1`–`H4`, `I1`–`I5`).
  - Написан набор из 22 unit-тестов в `tests/test_awg_config.py`, покрывающий все сценарии и граничные случаи.
- **Результат проверки**:
  - `python -m unittest tests/test_awg_config.py -v` — `Ran 22 tests in 0.008s — OK`.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
