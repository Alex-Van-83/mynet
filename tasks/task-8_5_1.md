# Задача 8_5_1: Интеграция в `ApplyEngine`, `watchers.py`, REST API (`api.py`) и `MyNetApp` (`app.py`)

- **Спринт**: `8` (Динамические IP-списки по доменным группам (`dnsmasq` + `ipset`))
- **Ветка задачи**: `8_5`
- **Подзадача**: `1`
- **Статус**: `done`
- **Depends on**: `8_3_1`, `8_4_1`

## Контекст и цель
Связать `DomainGroupManager`, `DnsManager`, обновлённый `IPSetManager` и `net_rules` воедино на уровне оркестрации (`ApplyEngine`), фонового обновления (`IPSetUpdater`), REST API (`MyNetAPIService`) и точки входа (`MyNetApp`).

## Файлы в работе (Scope)
### Разрешённые для изменения/создания файлы (СТРОГО ТОЛЬКО ОНИ):
- `mynet/apply_engine.py` — интеграция `DomainGroupManager` и `DnsManager` в `apply()`, `uninstall()` и `collect_diagnostics()`.
- `mynet/watchers.py` — обновление URL доменных групп в `IPSetUpdater.run_once()` с мягким перезапуском `dnsmasq` при `dns.enabled: true`.
- `mynet/api.py` — эндпоинты `/api/domain-groups*`, `/api/dns`, `/api/ipsets/{id}/flush` и поддержка живых счётчиков для динамических `ipset` в `GET /api/ipsets`.
- `mynet/app.py` — добавление `domain_groups_dir` в `AppPaths`, инициализация и проброс `DomainGroupManager` и `DnsManager` в `ApplyEngine`, `IPSetUpdater` и `MyNetAPIService`.
- `tests/test_apply_engine.py`, `tests/test_watchers.py`, `tests/test_api.py`, `tests/test_app.py` — unit-тесты интеграции и всех новых API-эндпоинтов.

### Файлы только для чтения (контекст):
- `docs/specification.md` (разделы 4.5, 5 п.9, 10, 12 `ADR-001`).
- `mynet/constants.py`, `mynet/env.py`, `mynet/validation.py`, `mynet/store.py`, `mynet/domain_groups.py`, `mynet/dns_manager.py`, `mynet/ipset_manager.py`, `mynet/net_rules.py`.

## Что нужно сделать (ТЗ)
1. **`mynet/apply_engine.py`**:
   - В `ApplyEngine.__init__`: добавить опциональные параметры `domain_group_manager: DomainGroupManager | None = None` и `dns_manager: DnsManager | None = None` (если не переданы — создавать дефолтные с тем же `lock` и `env`, чтобы все существующие вызовы и тесты остались совместимыми!).
   - В `ApplyEngine.apply(...)`:
     - синхронизировать доменные группы через `self._domain_group_manager.ensure_all_groups(settings.get("domain_groups") or (), fetch_missing=True)` (ошибки загрузки URL не должны ломать `apply`);
     - синхронизировать `ipsets` (как раньше — теперь поддерживает и `static`, и `dynamic`);
     - после создания `ipsets` и применения сетевых правил применить DNS: `domains_map = self._domain_group_manager.get_all_domains_map(settings.get("domain_groups") or ())`; вызвать `self._dns_manager.apply_dns(target_container, settings, domains_map)` (если `dns.enabled: true`, поднимает/перезапускает `dnsmasq`; если `false`, останавливает `dnsmasq`). При ошибке запуска `dnsmasq` — зафиксировать в `errors` / `warnings`, не оставляя полусломанных правил.
   - В `ApplyEngine.uninstall(...)`:
     - остановить `dnsmasq` и удалить его конфиг/PID (`self._dns_manager.stop_dns(target_container)`).
   - В `ApplyEngine.collect_diagnostics(...)`:
     - добавить диагностическую секцию `"dnsmasq"` (например, проверка PID/процесса `dnsmasq` и вывод первых строк `/tmp/mynet-dnsmasq.conf` без секретов).

2. **`mynet/watchers.py`**:
   - В `IPSetUpdater.__init__`: добавить опциональные `domain_group_manager: DomainGroupManager | None = None` и `dns_manager: DnsManager | None = None`.
   - В `IPSetUpdater.run_once(...)`:
     - для `ipsets`: обновлять только наборы с `mode != "dynamic"` и непустыми `urls` (динамические не имеют URL);
     - если `self._domain_group_manager is not None`: найти все `domain_groups` с непустыми `urls`, обновить каждую через `sync_group(group_cfg, fetch_urls=True)`;
     - если обновилась хотя бы одна доменная группа, `self._dns_manager is not None` и в `snapshot.get("dns", {}).get("enabled") is True`: пересобрать `domains_map` и вызвать `self._dns_manager.apply_dns(target_container, snapshot, domains_map)` (мягкий перезапуск `dnsmasq` без сброса `ipset`).

3. **`mynet/api.py`**:
   - В `MyNetAPIService.__init__`: добавить опциональные `domain_group_manager: DomainGroupManager | None = None` и `dns_manager: DnsManager | None = None` (создавать дефолтные при `None` для обратной совместимости).
   - Добавить эндпоинты (все требуют авторизацию cookie-сессии):
     - `GET /api/domain-groups` — список доменных групп с runtime-статусами (`last_update_at`, `domain_count`, `last_error`) и полем `dns_enabled: bool`.
     - `POST /api/domain-groups` — создание (`201 Created`), загрузка URL (`sync_group(..., fetch_urls=True)`), если `dns.enabled` — пересборка `dnsmasq` через `apply_engine.apply()` (или `dns_manager.apply_dns`).
     - `PUT /api/domain-groups/{id}` — обновление (`200 OK`), `sync_group`, пересборка `dnsmasq` если `dns.enabled`.
     - `POST /api/domain-groups/{id}/refresh` — ручное обновление URL (`sync_group(..., fetch_urls=True)`), пересборка `dnsmasq` если `dns.enabled`.
     - `DELETE /api/domain-groups/{id}` — удаление (`409 Conflict` если используется в `ipset`), удаление кэш-файлов (`remove_group_files`).
     - `GET /api/dns` — возвращает `{"dns": <settings.dns>, "status": <DnsRuntimeStatus.to_dict()>}`.
     - `PUT /api/dns` — валидация и сохранение через `store.update_dns(payload)`, немедленный `apply_engine.apply()` под lock, возвращает обновлённые `dns`, `status` и `apply`.
     - `POST /api/ipsets/{id}/flush` — проверяет, что `ipset` существует (иначе `404`), и что `mode == "dynamic"` (для `static` вернуть `400 Bad Request` с понятным сообщением), вызывает `ipset_manager.flush_ipset(container_name, ipset_id)` и возвращает обновлённый `ipset` со статусом.
   - Обновить существующие эндпоинты `ipsets`:
     - `GET /api/ipsets` — если есть хотя бы один `mode == "dynamic"`, запросить `ipset_manager.read_kernel_entry_counts(container_name)` (при недоступности контейнера — безопасно фоллбэк `{}`) и передать в `enrich_ipsets_with_status(..., live_counts=live_counts)`;
     - `POST /api/ipsets/{id}/refresh` — для `mode == "dynamic"` вернуть `400 Bad Request` (у динамических нет URL, используется `/flush`);
     - `POST /api/ipsets` и `PUT /api/ipsets/{id}` — работают для обоих режимов (`static` и `dynamic`), при `dynamic` вызывают `apply` (чтобы создать сет и обновить конфиг `dnsmasq`).

4. **`mynet/app.py`**:
   - В `AppPaths` добавить `domain_groups_dir: Path = Path(DEFAULT_DOMAIN_GROUPS_DIR)` и обновить `from_base_dir`.
   - В `MyNetApp.__init__` создать `self.domain_group_manager = DomainGroupManager(...)` и `self.dns_manager = DnsManager(self.docker)` и прокинуть их в `ApplyEngine`, `IPSetUpdater`, `MyNetAPIService`.

5. **Unit-тесты**:
   - Обновить и дополнить `tests/test_apply_engine.py`, `tests/test_watchers.py`, `tests/test_api.py`, `tests/test_app.py`.

## Критерии готовности и проверка (Verification)
- [x] `ApplyEngine.apply` и `uninstall` корректно управляют доменными группами и `dnsmasq`.
- [x] `IPSetUpdater` обновляет URL доменных групп и перезапускает `dnsmasq` без сброса `ipset`.
- [x] Все новые REST API эндпоинты (`/api/domain-groups*`, `/api/dns`, `/api/ipsets/{id}/flush`) реализованы и покрыты тестами (включая `400`, `401`, `404`, `409`).
- [x] Все старые тесты продолжают проходить.
- Команда проверки: `python -m unittest tests.test_apply_engine tests.test_watchers tests.test_api tests.test_app -v`

---

## Отчёт о выполнении
*(Заполняется субагентом-исполнителем по завершении)*
- **Итоговый статус**: `done`
- **Изменённые файлы**:
  - `mynet/apply_engine.py`
  - `mynet/watchers.py`
  - `mynet/api.py`
  - `mynet/app.py`
  - `tests/test_apply_engine.py`
  - `tests/test_watchers.py`
  - `tests/test_api.py`
  - `tests/test_app.py`
  - `tasks/task-8_5_1.md`
- **Что сделано**:
  - В `ApplyEngine` (`mynet/apply_engine.py`) добавлены опциональные `domain_group_manager` и `dns_manager` (с обратно совместимыми дефолтами), интегрированы синхронизация `domain_groups` (с безопасной обработкой ошибок загрузки URL в `warnings`), применение `dnsmasq` после создания `ipsets` и сетевых правил (с фиксацией ошибок и откатом/остановкой `dnsmasq` при сбое), остановка `dnsmasq` в `uninstall()` и read-only диагностическая секция `"dnsmasq"` в `collect_diagnostics()`.
  - В `IPSetUpdater` (`mynet/watchers.py`) добавлены опциональные `domain_group_manager` и `dns_manager`; `run_once()` пропускает динамические `ipsets`, обновляет URL доменных групп и при `dns.enabled: true` мягко перезапускает `dnsmasq` без сброса `ipset`.
  - В `MyNetAPIService` (`mynet/api.py`) добавлены `domain_group_manager` и `dns_manager`, реализованы защищённые cookie-сессией эндпоинты `GET/POST /api/domain-groups`, `PUT/DELETE /api/domain-groups/{id}`, `POST /api/domain-groups/{id}/refresh`, `GET/PUT /api/dns`, `POST /api/ipsets/{id}/flush`; обновлены `GET/POST/PUT /api/ipsets` (поддержка `mode: "dynamic"`, живые счётчики ядра, `apply` при изменениях динамических наборов) и `POST /api/ipsets/{id}/refresh` (`400 Bad Request` для `dynamic`).
  - В `AppPaths` и `MyNetApp` (`mynet/app.py`) добавлен `domain_groups_dir`, инициализированы `DomainGroupManager` и `DnsManager` с общим `store.lock` и проброшены в `ApplyEngine`, `IPSetUpdater`, `MyNetAPIService`.
  - Дополнены unit- и интеграционные тесты в `tests/test_apply_engine.py`, `tests/test_watchers.py`, `tests/test_api.py`, `tests/test_app.py`.
- **Результат проверки**:
  - `python -m unittest tests.test_apply_engine tests.test_watchers tests.test_api tests.test_app -v` — `Ran 54 tests in 6.616s — OK`.
- **Проблемы / блокеры** *(если есть)*:
  - Нет.
