# DoTVPN — Implementation Checklist / Чек-лист реализации

For third-party implementers · Для сторонних разработчиков  
Applies to: **DoTVPN v1.0** · Date: 2026-12-03  
**Author: LinLLC**

[English](#english) · [Русский](#русский)

> ⚠️ **Read `SECURITY.md` first.** It lists open issues that must be resolved by
> your implementation. The specification is a draft and contains contradictions.
>
> ⚠️ **Сначала прочитайте `SECURITY.md`.** Там перечислены открытые проблемы,
> которые должна решить ваша реализация. Спецификация — черновик и содержит
> противоречия.

---

<a name="english"></a>
## English

### 0. Before you start

- [ ] Read `SPECIFICATION.en.md` in full
- [ ] Read the **Open Issues** section of `SECURITY.md`
- [ ] Decide and document your resolution for each open issue (SNI/cert policy, nonce
      management, handshake framing, padding mechanism, MTU budget)
- [ ] Decide your conformance profile (see below)

### Conformance profiles

| Profile | Scope |
|---------|-------|
| **Core** | URI parsing, TLS 1.3 + PQ, DoT framing, DNS codec, AEAD, framing/mux, errors |
| **Full** | Core + all stealth mechanisms (SNI rotation, noise, padding, shaping) |
| **Experimental** | Any deviation from v1.0 — MUST NOT be labeled "v1.0 compatible" |

### 1. Configuration / URI

- [ ] Scheme is exactly `dotvpn`
- [ ] Parse with a standard RFC 3986 parser; `userinfo` = PSK, `host`, `port`
- [ ] Percent-decode `userinfo` and parameter values exactly once
- [ ] Default port `853` when absent
- [ ] `sni` parsed as comma-separated list; trim whitespace; reject empty entries
- [ ] Validate `mtu` against the QNAME budget (see §4) — reject impossible values
- [ ] Unknown parameters: ignore, but log at debug level
- [ ] Never write the PSK to logs, crash dumps, analytics, or plaintext config exports
- [ ] Fragment (`#name`) treated as display-only, never sent on the wire

### 2. Transport / TLS

- [ ] TCP to port 853 (or configured port); TCP keepalive enabled
- [ ] TLS **1.3 only**; reject downgrade to 1.2
- [ ] Hybrid PQ group `X25519MLKEM768` negotiated; abort if unavailable
- [ ] ALPN offers exactly `do-t`; verify negotiated value
- [ ] **Certificate validation ON by default.** No `InsecureSkipVerify` in release builds
- [ ] SNI selection policy documented and consistent with your certificate policy
      (see Open Issue #1)
- [ ] 0-RTT disabled
- [ ] Session resumption: ensure tickets are not linkable across SNI rotations
- [ ] Connection timeout, read/write deadlines, and idle timeout implemented

### 3. DoT framing (RFC 7858)

- [ ] Every message prefixed with 2-byte big-endian length
- [ ] Length excludes the prefix itself
- [ ] Enforce a maximum message size; reject oversized frames before allocation
- [ ] Handle partial reads/writes (TCP is a stream, not a message boundary)
- [ ] Pipeline multiple queries without waiting for each response
- [ ] Match responses to queries by DNS TXID; handle out-of-order responses

### 4. DNS codec (RFC 1035 / RFC 4648)

- [ ] Header fields correct: TXID, flags (`0x0100` query / `0x8180` response), counts
- [ ] QNAME labels ≤ 63 bytes; total QNAME ≤ 253 bytes — **enforced, not assumed**
- [ ] Base32 (RFC 4648 alphabet `A–Z`, `2–7`), **no `=` padding**, canonical case
- [ ] Compute the real payload budget: `(253 − suffix − label overhead) / 1.6`
- [ ] Compression pointers (`0xC00C`) used in answers; parser handles pointers safely
- [ ] **Pointer-loop protection** with a hard hop limit (parser DoS vector)
- [ ] TXT RDATA split into ≤255-byte character-strings; multiple strings supported
- [ ] Parser rejects: truncated labels, count mismatches, RDLENGTH overflow, trailing garbage
- [ ] Parser is fuzz-tested (see §10)
- [ ] Padding implemented as **EDNS(0) padding (RFC 8467)**, not appended bytes
      (see Open Issue #4)

### 5. Payload cryptography

- [ ] HKDF-SHA256 with the exact `salt` / `info` labels from spec §6.3
- [ ] Separate keys for encryption and authentication; distinct from TLS keys
- [ ] AES-256-GCM; 12-byte nonce; 16-byte tag verified before any parsing
- [ ] AD binds TXID + Session ID (and ideally direction flag)
- [ ] **Nonce never repeats under one key.** Rekey well before the 16-bit sequence
      space wraps (see Open Issue #3) — or extend the counter
- [ ] Direction separation: client→server and server→client use distinct keys/nonces
- [ ] Constant-time tag comparison; no early-exit on tag mismatch timing
- [ ] Key material zeroized on session end; never logged
- [ ] PSK from URI is used only as specified; never transmitted on the wire

### 6. Framing, sessions, multiplexing

- [ ] Frame = Session ID (2) + Seq (2) + Flags (1) + ciphertext
- [ ] Session IDs allocated **uniquely**, not randomly (collision avoidance)
- [ ] Reassembly buffer with bounds: max frames, max bytes, max age per session
- [ ] Duplicate and out-of-window frames dropped deterministically
- [ ] Sliding window (64 frames), ACK every 16 frames or 100 ms
- [ ] Retransmit with exponential backoff; give up after N attempts → RST
- [ ] `SYN` carries the proxy header; `FIN`/`RST` tear down cleanly and free buffers
- [ ] Half-close semantics defined and tested
- [ ] Idle sessions reaped; per-connection session cap enforced

### 7. Stealth mechanisms (Full profile)

- [ ] SNI rotation on each new connection / reconnect
- [ ] Noise engine emits real `A`/`AAAA` queries; responses handled normally
- [ ] Noise domain list is configurable and plausible for the user's locale
- [ ] Padding via EDNS(0); size distribution documented
- [ ] Traffic shaping intervals implemented; **throughput impact measured and disclosed**
- [ ] All stealth features can be tuned, but defaults are the spec defaults
- [ ] No claim of "undetectable" in your product marketing (see `SECURITY.md`)

### 8. Errors and reconnection

- [ ] Error codes per spec §11.1 mapped to actions
- [ ] Reconnect with exponential backoff (3 s → 6 s → 12 s …), max 8 attempts
- [ ] New SNI chosen on each reconnect attempt
- [ ] In-flight sessions fail cleanly; no silent data loss
- [ ] Distinguish fatal (auth/crypto) from transient (network) errors — do not retry
      authentication failures in a tight loop

### 9. Platform and integration

- [ ] TUN mode: privilege requirements documented (root / administrator / VPN API)
- [ ] Mobile: use platform VPN APIs (Android `VpnService`, iOS `NetworkExtension`)
- [ ] Routing: avoid loops — the tunnel's own socket must bypass the TUN route
- [ ] DNS leak check: system resolver must not bypass the tunnel unintentionally
- [ ] Kill-switch / block-on-disconnect behavior documented
- [ ] Resource limits: memory per connection, file descriptors, goroutines/threads

### 10. Testing and conformance

- [ ] Unit tests for DNS codec, Base32, framing, HKDF vectors
- [ ] **Fuzzing** of the DNS parser and frame reassembler (malformed, truncated, hostile)
- [ ] Interop test against a second independent implementation, if available
- [ ] Capture pcaps and verify: valid DNS structure, correct ALPN, correct length prefixes
- [ ] Statistical review of traffic profile vs. real DoT baseline
- [ ] Negative tests: bad cert, wrong ALPN, truncated frames, tag failure, seq wrap
- [ ] Load test: session exhaustion, memory growth, reassembly timeouts
- [ ] Publish your test vectors — no official vectors exist

### 11. Release, labeling, attribution

- [ ] Label as **"DoTVPN v1.0 compatible"** only if all Core items pass
- [ ] Publish a deviations list if any behavior differs from the spec
- [ ] Provide attribution to **LinLLC** as the specification author; comply with **CC BY-SA 4.0**
- [ ] State clearly that your implementation is **not an official product of LinLLC**
- [ ] Perform an independent security review before public release
- [ ] Provide a security contact for your own implementation

### MUST NOT

- ❌ Ship with certificate validation disabled by default
- ❌ Reuse an AES-GCM nonce under the same key
- ❌ Append raw bytes after a DNS message and call it "padding"
- ❌ Claim guaranteed undetectability against DPI/TSPU
- ❌ Present your implementation as official or endorsed by **LinLLC**

---

<a name="русский"></a>
## Русский

### 0. Перед началом

- [ ] Прочитать `SPECIFICATION.ru.md` целиком
- [ ] Прочитать раздел **«Открытые проблемы»** в `SECURITY.md`
- [ ] Принять и задокументировать решение по каждой открытой проблеме (политика
      SNI/сертификата, управление nonce, фрейминг рукопожатия, механизм padding, бюджет MTU)
- [ ] Выбрать профиль соответствия (см. ниже)

### Профили соответствия

| Профиль | Объём |
|---------|-------|
| **Core** | Парсинг URI, TLS 1.3 + PQ, DoT-фрейминг, DNS-кодек, AEAD, фрейминг/mux, ошибки |
| **Full** | Core + все механизмы скрытности (ротация SNI, шум, padding, шейпинг) |
| **Experimental** | Любое отклонение от v1.0 — НЕЛЬЗЯ маркировать как «v1.0 compatible» |

### 1. Конфигурация / URI

- [ ] Схема строго `dotvpn`
- [ ] Парсинг стандартным парсером RFC 3986; `userinfo` = PSK, `host`, `port`
- [ ] Percent-декодирование `userinfo` и значений параметров ровно один раз
- [ ] Порт по умолчанию `853`, если не указан
- [ ] `sni` — список через запятую; обрезать пробелы; пустые записи отклонять
- [ ] Проверять `mtu` на соответствие бюджету QNAME (см. §4) — невозможные значения отклонять
- [ ] Неизвестные параметры игнорировать, логировать на уровне debug
- [ ] Никогда не писать PSK в логи, дампы, аналитику и plaintext-экспорт конфигов
- [ ] Fragment (`#name`) — только отображение, в сеть не передаётся

### 2. Транспорт / TLS

- [ ] TCP на порт 853 (или заданный); keepalive включён
- [ ] Только TLS **1.3**; даунгрейд до 1.2 отклонять
- [ ] Согласована гибридная PQ-группа `X25519MLKEM768`; при недоступности — обрыв
- [ ] ALPN предлагает ровно `do-t`; согласованное значение проверяется
- [ ] **Проверка сертификата включена по умолчанию.** Никакого `InsecureSkipVerify` в релизах
- [ ] Политика выбора SNI задокументирована и согласована с политикой сертификатов
      (см. Открытую проблему №1)
- [ ] 0-RTT отключён
- [ ] Возобновление сессии: тикеты не должны связывать соединения с разными SNI
- [ ] Реализованы таймауты подключения, чтения/записи и простоя

### 3. DoT-фрейминг (RFC 7858)

- [ ] Каждое сообщение с 2-байтовым префиксом длины (big-endian)
- [ ] Длина не включает сам префикс
- [ ] Ограничение максимального размера; отклонение до выделения памяти
- [ ] Обработка частичных чтений/записей (TCP — поток, а не границы сообщений)
- [ ] Пайплайнинг запросов без ожидания каждого ответа
- [ ] Сопоставление ответов запросам по DNS TXID; обработка внеочередных ответов

### 4. DNS-кодек (RFC 1035 / RFC 4648)

- [ ] Корректные поля заголовка: TXID, флаги (`0x0100` запрос / `0x8180` ответ), счётчики
- [ ] Метки QNAME ≤ 63 байта; общий QNAME ≤ 253 байта — **проверяется, а не предполагается**
- [ ] Base32 (алфавит RFC 4648 `A–Z`, `2–7`), **без `=`**, канонический регистр
- [ ] Рассчитан реальный бюджет: `(253 − суффикс − служебные байты) / 1.6`
- [ ] Указатели сжатия (`0xC00C`) в ответах; парсер безопасно их обрабатывает
- [ ] **Защита от петель указателей** с жёстким лимитом переходов (вектор DoS)
- [ ] TXT RDATA разбит на character-strings ≤255 байт; поддерживается несколько строк
- [ ] Парсер отклоняет: обрезанные метки, несоответствие счётчиков, переполнение RDLENGTH, мусор в конце
- [ ] Парсер покрыт фаззингом (см. §10)
- [ ] Padding реализован как **EDNS(0) padding (RFC 8467)**, а не дописанные байты
      (см. Открытую проблему №4)

### 5. Криптография полезной нагрузки

- [ ] HKDF-SHA256 с точными `salt` / `info` из §6.3 спецификации
- [ ] Ключи шифрования и аутентификации разделены; отличаются от ключей TLS
- [ ] AES-256-GCM; nonce 12 байт; тег 16 байт проверяется до любого разбора
- [ ] AD привязывает TXID + Session ID (желательно также флаг направления)
- [ ] **Nonce никогда не повторяется под одним ключом.** Rekey задолго до переполнения
      16-битного счётчика (см. Открытую проблему №3) — либо расширенный счётчик
- [ ] Разделение направлений: client→server и server→client — разные ключи/nonce
- [ ] Сравнение тега в постоянном времени; без раннего выхода по таймингу
- [ ] Обнуление ключевого материала при завершении сессии; ключи не логируются
- [ ] PSK из URI используется только по назначению и никогда не передаётся в сеть

### 6. Фрейминг, сессии, мультиплексирование

- [ ] Фрейм = Session ID (2) + Seq (2) + Flags (1) + ciphertext
- [ ] Session ID выделяются **уникально**, а не случайно (избежание коллизий)
- [ ] Буфер сборки с лимитами: макс. фреймов, байт, время жизни на сессию
- [ ] Дубликаты и фреймы вне окна отбрасываются детерминированно
- [ ] Скользящее окно (64 фрейма), ACK каждые 16 фреймов или 100 мс
- [ ] Повторная отправка с экспоненциальным backoff; после N попыток → RST
- [ ] `SYN` несёт прокси-заголовок; `FIN`/`RST` корректно освобождают буферы
- [ ] Семантика полузакрытия определена и протестирована
- [ ] Простаивающие сессии удаляются; лимит сессий на соединение соблюдается

### 7. Механизмы скрытности (профиль Full)

- [ ] Ротация SNI при каждом новом подключении / переподключении
- [ ] Генератор шума отправляет настоящие `A`/`AAAA`-запросы; ответы обрабатываются штатно
- [ ] Список доменов для шума настраиваемый и правдоподобный для локали пользователя
- [ ] Padding через EDNS(0); распределение размеров задокументировано
- [ ] Интервалы шейпинга реализованы; **влияние на скорость измерено и раскрыто**
- [ ] Все механизмы настраиваемы, но значения по умолчанию — из спецификации
- [ ] Никаких заявлений о «неотличимости» в маркетинге продукта (см. `SECURITY.md`)

### 8. Ошибки и переподключение

- [ ] Коды ошибок по §11.1 сопоставлены с действиями
- [ ] Переподключение с экспоненциальным backoff (3 с → 6 с → 12 с …), макс. 8 попыток
- [ ] Новый SNI при каждой попытке
- [ ] Активные сессии завершаются корректно; без тихой потери данных
- [ ] Различать фатальные ошибки (аутентификация/крипто) и временные (сеть) — не зацикливать
      повторные попытки при ошибке аутентификации

### 9. Платформа и интеграция

- [ ] Режим TUN: требования к привилегиям задокументированы (root / администратор / VPN API)
- [ ] Мобильные: платформенные VPN API (Android `VpnService`, iOS `NetworkExtension`)
- [ ] Маршрутизация: сокет самого туннеля должен обходить маршрут TUN (без петель)
- [ ] Проверка утечек DNS: системный резолвер не должен обходить туннель непреднамеренно
- [ ] Поведение kill-switch / блокировки при обрыве задокументировано
- [ ] Лимиты ресурсов: память на соединение, файловые дескрипторы, горутины/потоки

### 10. Тестирование и соответствие

- [ ] Юнит-тесты DNS-кодека, Base32, фрейминга, векторы HKDF
- [ ] **Фаззинг** DNS-парсера и сборщика фреймов (битые, обрезанные, враждебные пакеты)
- [ ] Interop-тест со второй независимой реализацией, если доступна
- [ ] Захват pcap и проверка: валидная структура DNS, корректный ALPN, корректные префиксы длины
- [ ] Статистический анализ профиля трафика против базовой линии реального DoT
- [ ] Негативные тесты: плохой сертификат, неверный ALPN, обрезанные фреймы, ошибка тега, переполнение seq
- [ ] Нагрузочные тесты: исчерпание сессий, рост памяти, таймауты сборки
- [ ] Опубликовать свои тест-векторы — официальных не существует

### 11. Релиз, маркировка, атрибуция

- [ ] Маркировка **«DoTVPN v1.0 compatible»** только при прохождении всех пунктов Core
- [ ] Публикация списка отклонений, если поведение отличается от спецификации
- [ ] Атрибуция **LinLLC** как автора спецификации; соблюдение **CC BY-SA 4.0**
- [ ] Явное указание, что реализация **не является официальным продуктом LinLLC**
- [ ] Независимый аудит безопасности до публичного релиза
- [ ] Свой контакт для сообщений о уязвимостях

### ЗАПРЕЩЕНО

- ❌ Выпускать с отключённой по умолчанию проверкой сертификата
- ❌ Повторно использовать nonce AES-GCM под одним ключом
- ❌ Дописывать сырые байты после DNS-сообщения и называть это «padding»
- ❌ Заявлять о гарантированной неотличимости от DPI/ТСПУ
- ❌ Выдавать свою реализацию за официальную или одобренную **LinLLC**