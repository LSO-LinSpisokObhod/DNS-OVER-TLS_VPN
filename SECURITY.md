# DoTVPN — Security Model / Модель безопасности

Applies to: **DoTVPN v1.0 (Draft)** · Date: 2026-12-03  
**Author: LinLLC**

[English](#english) · [Русский](#русский)

> **Scope:** this document covers the **protocol design**, not any software.
> No official implementation exists. Third-party implementers are responsible
> for the security of their own code.
>
> **Область:** документ описывает **конструкции протокола**, а не программное обеспечение.
> Официальной реализации не существует. За безопасность своего кода отвечают
> сторонние разработчики.

---

<a name="english"></a>
## English

### 1. Assets

| Asset | Why it matters |
|-------|----------------|
| Payload confidentiality | User traffic contents |
| Payload integrity | Prevent injection / modification |
| PSK (`userinfo` in URI) | Grants access to the server; leak = impersonation |
| Session keys | Compromise = full traffic decryption |
| Traffic metadata | Reveals that a tunnel is in use, and to where |
| Server availability | Target for blocking, exhaustion, abuse |
| User identity / location | Correlation across connections |

### 2. Trust boundaries

```
[User apps] ── trusted ── [Client] ── UNTRUSTED NETWORK ── [Server] ── [Internet]
                                  ↑
                        observer / on-path attacker / DPI
```

- The client does **not** trust the network.
- The client **must** authenticate the server (TLS certificate).
- The server does **not** trust client-supplied lengths, counts, or offsets.
- Neither side trusts the peer's framing state without bounds checks.

### 3. Adversary model

| Adversary | Capabilities | In scope? |
|-----------|--------------|-----------|
| Passive observer | Records traffic, metadata, timing | ✅ Yes |
| On-path active | Drops, injects, resets, throttles | ✅ Yes |
| State-level DPI (TSPU) | Statistical/ML classification, SNI/IP blocklists, active probing | ✅ Yes |
| Malicious server | Sees decrypted payload and destinations | ✅ Partially (user must trust server) |
| Malicious client | Abuse, resource exhaustion, forged frames | ✅ Yes |
| Future quantum adversary | Records now, decrypts later | ✅ Yes (PQ design goal) |
| Compromised endpoint | Malware on user device | ❌ Out of scope |
| Global passive correlation | Timing correlation at both ends | ❌ Out of scope |

### 4. Threats and mitigations

| Threat | Mitigation in spec | Residual risk |
|--------|--------------------|---------------|
| Payload disclosure | TLS 1.3 + inner AES-256-GCM | Low, if implemented correctly |
| Harvest Now, Decrypt Later | X25519MLKEM768 hybrid KEM | Low |
| MITM / impersonation | TLS certificate validation | **High if validation disabled** |
| Replay | 0-RTT disabled; sequence-based nonce | Medium — needs strict nonce discipline |
| Tampering / injection | AEAD tag over payload + AD | Low |
| Port blocking | Port 853 (DoT) | Medium — 853 can be blocked or redirected |
| SNI-based blocking | SNI pool rotation | Medium — see Open Issue #1 |
| Protocol classification | Valid DNS wire format inside TLS | **High** — see §6 |
| Statistical traffic analysis | Noise, padding, shaping | **High** — see §6 |
| Active probing by DPI | Server should behave as a real resolver | **High** — not fully specified |
| Parser DoS / RCE | Bounds checks required (checklist) | Depends on implementation |
| Session exhaustion | Per-connection caps, reaping | Depends on implementation |
| PSK leakage (logs, QR, clipboard) | Implementation requirement | Medium |
| Open-proxy abuse | PSK authentication + rate limits | Depends on deployment |

### 5. ⚠️ Known open issues (MUST be resolved by implementers)

These are **design-level contradictions or gaps in v1.0**. They are listed honestly
so implementers do not silently ship insecure or non-conforming behavior.

#### Issue #1 — SNI rotation vs. certificate validation (CRITICAL)

The spec suggests rotating SNI across unrelated third-party domains
(e.g. `dns.google`, `quad9.net`, `ya.ru`) while connecting to your own server.
A server cannot present a valid certificate for names it does not control.
This forces a choice between **strict validation** (connection fails) and
**disabled validation** (MITM trivially possible).

**Recommended resolutions (pick one and document it):**
- Use only domains **you control**, all covered by the server certificate (SAN list).
- Use a single owned domain and rely on **ECH** to hide the name, if available.
- Treat cross-domain SNI as an explicitly **insecure experimental mode**, off by default,
  with a loud user warning. **Never** silently disable validation.

#### Issue #2 — PQ handshake framing breaks the DNS camouflage (HIGH)

Spec §6.2 exchanges raw length-prefixed PQ public keys / ciphertexts immediately after
the TLS handshake. Those bytes are **not** valid DNS wire format, contradicting §5.3/§7
("everything inside TLS is DNS"). A DPI that parses the DoT stream sees a malformed
first message — a strong fingerprint.

**Recommended resolutions:**
- Rely on **TLS-native PQ** (`X25519MLKEM768`) and drop the redundant inner handshake, or
- Carry any inner handshake **inside valid DNS messages** (e.g. TXT queries/responses), or
- Derive inner keys from the TLS exporter (RFC 8446 §7.5) with no extra wire messages.

#### Issue #3 — Nonce reuse on sequence wrap (CRITICAL)

Nonce = `nonce_base XOR sequence_number`, with a **16-bit** Seq field. After 65536 frames
the sequence wraps and the nonce repeats under the same key. For AES-GCM this is
catastrophic (authentication key recovery, plaintext XOR leakage).

**Recommended resolutions:**
- Mandatory rekey after at most `2^15` frames per direction, with confirmed key rotation, or
- Extend the counter to 64 bits inside the encrypted payload, or
- Use a monotonic per-direction counter that never resets without a new key.

#### Issue #4 — Padding must not corrupt DNS (HIGH)

"Append random bytes to the end of the DNS packet" produces malformed messages.

**Resolution:** use **EDNS(0) padding (RFC 8467)** inside the OPT record, or pad within
TXT character-strings. Never append trailing garbage after the DNS message.

#### Issue #5 — MTU budget inconsistency (MEDIUM)

The parameter table defaults to `mtu=120`, but earlier examples used `mtu=200`.
With Base32 expansion (×1.6) plus a domain suffix, 200 raw bytes can exceed the
253-byte QNAME limit.

**Resolution:** compute the budget from the actual suffix length; reject or clamp
`mtu` values that cannot fit. Document the formula in your implementation.

#### Issue #6 — Session ID collisions (MEDIUM)

Random 16-bit session IDs collide quickly (birthday bound ≈ 300 sessions for 50% risk).

**Resolution:** allocate IDs sequentially or from a free-list; reject reuse of live IDs.

#### Issue #7 — Active probing resistance unspecified (MEDIUM)

If the server does not answer ordinary DNS queries correctly, an active probe
identifies it as a non-resolver.

**Resolution:** the server should function as a genuine recursive/forwarding resolver
for non-tunnel queries, and require authentication before tunnel behavior is revealed.

### 6. Realistic expectations about stealth

**DoTVPN does not claim undetectability.** DNS tunneling is a mature detection domain.
Signals that survive the spec's camouflage include:

- High-entropy, long, machine-generated QNAME labels
- Elevated TXT query volume toward a single zone
- Query/response ratio and byte-volume asymmetry atypical for real DNS
- Sustained long-lived DoT connections with high message rates
- Absence of the natural domain-popularity distribution of real browsing
- Connection to a resolver that is not a known public provider

The noise engine and shaping **raise the cost** of naive classification; they do not
defeat a determined adversary with statistical models and active probing.
Implementers **must not** market this protocol as guaranteed to bypass any specific system.

### 7. Audit checklist

**Cryptography**
- [ ] HKDF labels match spec exactly; keys separated by purpose and direction
- [ ] Nonce uniqueness proven across the entire key lifetime (incl. reconnects, rekeys)
- [ ] AEAD tag verified before parsing; constant-time comparison
- [ ] No key material in logs, core dumps, or swap (where avoidable)
- [ ] PQ implementation from a maintained, audited library — no homegrown crypto

**Parsing and state machine**
- [ ] DNS parser fuzzed with malformed/truncated/hostile inputs
- [ ] Compression-pointer loop limit enforced
- [ ] All length/count fields bounds-checked before allocation
- [ ] Reassembly buffers capped by frames, bytes, and age
- [ ] Session teardown frees all state; no leaks under churn

**Transport**
- [ ] Certificate validation on by default; pinning optional and documented
- [ ] TLS 1.3 floor enforced; ALPN verified
- [ ] Behavior on downgrade/probing is safe (fail closed, not open)

**Traffic analysis**
- [ ] pcap review confirms valid DNS structure in every message
- [ ] Padding implemented via EDNS(0), not trailing bytes
- [ ] Measured overhead and throughput published honestly
- [ ] No detectable plaintext marker at connection start (Issue #2)

**Operations**
- [ ] PSK handling: no plaintext logs, safe storage, rotation procedure
- [ ] Rate limiting and abuse controls on the server side
- [ ] Kill-switch / fail-closed behavior on tunnel loss
- [ ] Dependency CVE monitoring and update policy

### 8. Recommended testing

| Test | Purpose |
|------|---------|
| Fuzzing (DNS + framing) | Memory safety, parser robustness |
| Negative crypto tests | Tag failure, nonce reuse detection, rekey correctness |
| pcap conformance capture | Verify DoT/DNS validity, ALPN, length prefixes |
| Baseline comparison | Statistical distance from real DoT traffic |
| Active-probe simulation | Does the server behave like a resolver? |
| Long-run soak | Seq wrap, rekey, memory growth, session churn |
| Interop | Two independent implementations exchange traffic |

### 9. Reporting issues

- **Specification issues** (ambiguities, contradictions, design flaws): report to the
  specification author (**LinLLC**) via the specification repository: `<add link>`.
- **Implementation vulnerabilities**: report to the author of that implementation.
  **LinLLC** cannot fix, support, or respond for third-party code.

### 10. Disclaimer

This document is a design-level analysis of a draft specification authored by **LinLLC**.
It is **not** a security guarantee, certification, or audit report. No official
implementation exists. Third-party implementations are welcome, but their security is
entirely their authors' responsibility. Users must comply with applicable law in their
jurisdiction.

---

<a name="русский"></a>
## Русский

### 1. Активы

| Актив | Значимость |
|-------|------------|
| Конфиденциальность данных | Содержимое пользовательского трафика |
| Целостность данных | Защита от инъекций и модификации |
| PSK (`userinfo` в URI) | Даёт доступ к серверу; утечка = имперсонация |
| Ключи сессии | Компрометация = расшифровка всего трафика |
| Метаданные трафика | Раскрывают факт использования туннеля и адресата |
| Доступность сервера | Цель блокировок, истощения ресурсов, злоупотребления |
| Личность / местоположение пользователя | Корреляция между соединениями |

### 2. Границы доверия

```
[Приложения] ── доверие ── [Клиент] ── НЕДОВЕРЕННАЯ СЕТЬ ── [Сервер] ── [Интернет]
                                        ↑
                          наблюдатель / активный MITM / DPI
```

- Клиент **не** доверяет сети.
- Клиент **обязан** аутентифицировать сервер (сертификат TLS).
- Сервер **не** доверяет длинам, счётчикам и смещениям от клиента.
- Ни одна сторона не доверяет состоянию фрейминга без проверок границ.

### 3. Модель противника

| Противник | Возможности | В области? |
|-----------|-------------|------------|
| Пассивный наблюдатель | Запись трафика, метаданных, таймингов | ✅ Да |
| Активный на пути | Дропы, инъекции, RST, троттлинг | ✅ Да |
| Государственный DPI (ТСПУ) | Статистика/ML-классификация, блокировки SNI/IP, активное зондирование | ✅ Да |
| Злонамеренный сервер | Видит расшифрованные данные и адресатов | ✅ Частично (пользователь должен доверять серверу) |
| Злонамеренный клиент | Злоупотребление, истощение ресурсов, подделка фреймов | ✅ Да |
| Будущий квантовый противник | Записывает сейчас, расшифровывает позже | ✅ Да (цель PQ) |
| Скомпрометированное устройство | Вредоносное ПО у пользователя | ❌ Вне области |
| Глобальная корреляция таймингов | Наблюдение на обоих концах | ❌ Вне области |

### 4. Угрозы и меры

| Угроза | Мера в спецификации | Остаточный риск |
|--------|---------------------|-----------------|
| Раскрытие данных | TLS 1.3 + внутренний AES-256-GCM | Низкий при корректной реализации |
| Harvest Now, Decrypt Later | Гибридный KEM X25519MLKEM768 | Низкий |
| MITM / имперсонация | Проверка сертификата TLS | **Высокий при отключённой проверке** |
| Replay | 0-RTT отключён; nonce на счётчике | Средний — нужна строгая дисциплина nonce |
| Подмена / инъекция | AEAD-тег над данными + AD | Низкий |
| Блокировка порта | Порт 853 (DoT) | Средний — 853 может блокироваться/перенаправляться |
| Блокировка по SNI | Ротация пула SNI | Средний — см. Проблему №1 |
| Классификация протокола | Валидный DNS wire format внутри TLS | **Высокий** — см. §6 |
| Статистический анализ | Шум, padding, шейпинг | **Высокий** — см. §6 |
| Активное зондирование DPI | Сервер должен вести себя как резолвер | **Высокий** — не описано полностью |
| DoS / RCE парсера | Требуются проверки границ (чек-лист) | Зависит от реализации |
| Исчерпание сессий | Лимиты и сборка мусора | Зависит от реализации |
| Утечка PSK (логи, QR, буфер) | Требование к реализации | Средний |
| Злоупотребление open-proxy | Аутентификация PSK + rate limit | Зависит от развёртывания |

### 5. ⚠️ Известные открытые проблемы (ОБЯЗАТЕЛЬНЫ к решению реализатором)

Это **противоречия и пробелы уровня проектирования в v1.0**. Они перечислены честно,
чтобы разработчики не выпустили небезопасное или несоответствующее поведение молча.

#### Проблема №1 — Ротация SNI vs. проверка сертификата (КРИТИЧНО)

Спецификация предлагает ротацию SNI по чужим доменам (`dns.google`, `quad9.net`, `ya.ru`)
при подключении к собственному серверу. Сервер не может предъявить валидный сертификат
на имена, которыми не владеет. Это вынуждает выбирать между **строгой проверкой**
(соединение падает) и **отключённой проверкой** (тривиальный MITM).

**Рекомендуемые решения (выбрать одно и задокументировать):**
- Использовать только **свои** домены, покрытые сертификатом сервера (SAN-список).
- Один собственный домен + **ECH** для скрытия имени, если доступно.
- Кросс-доменный SNI — явно **небезопасный экспериментальный режим**, выключен по
  умолчанию, с заметным предупреждением. **Никогда** не отключать проверку молча.

#### Проблема №2 — Фрейминг PQ-рукопожатия ломает DNS-маскировку (ВЫСОКИЙ)

§6.2 обменивается сырыми PQ-ключами/шифртекстами с префиксом длины сразу после
TLS-рукопожатия. Эти байты **не** являются валидным DNS wire format, что противоречит
§5.3/§7 («всё внутри TLS — DNS»). DPI, разбирающий DoT-поток, увидит некорректное
первое сообщение — сильный фингерпринт.

**Рекомендуемые решения:**
- Опираться на **PQ внутри TLS** (`X25519MLKEM768`) и убрать избыточное внутреннее
  рукопожатие, либо
- Перенести внутреннее рукопожатие **внутрь валидных DNS-сообщений** (например, TXT), либо
- Деривировать внутренние ключи из TLS-экспортёра (RFC 8446 §7.5) без дополнительных
  сообщений в сети.

#### Проблема №3 — Повтор nonce при переполнении счётчика (КРИТИЧНО)

Nonce = `nonce_base XOR sequence_number`, поле Seq — **16 бит**. После 65536 фреймов
счётчик переполняется и nonce повторяется под тем же ключом. Для AES-GCM это
катастрофа (восстановление ключа аутентификации, утечка XOR открытых текстов).

**Рекомендуемые решения:**
- Обязательный rekey не позднее `2^15` фреймов на направление с подтверждённой ротацией, либо
- Расширить счётчик до 64 бит внутри зашифрованной нагрузки, либо
- Монотонный счётчик на направление, никогда не сбрасываемый без нового ключа.

#### Проблема №4 — Padding не должен ломать DNS (ВЫСОКИЙ)

«Дописать случайные байты в конец DNS-пакета» создаёт некорректные сообщения.

**Решение:** использовать **EDNS(0) padding (RFC 8467)** внутри OPT-записи либо padding
внутри TXT character-strings. Никогда не дописывать мусор после DNS-сообщения.

#### Проблема №5 — Несоответствие бюджета MTU (СРЕДНИЙ)

В таблице параметров `mtu=120`, а в ранних примерах встречалось `mtu=200`. С учётом
расширения Base32 (×1.6) и суффикса домена 200 сырых байт могут превысить лимит
QNAME в 253 байта.

**Решение:** вычислять бюджет из фактической длины суффикса; отклонять или ограничивать
невозможные значения `mtu`. Задокументировать формулу в реализации.

#### Проблема №6 — Коллизии Session ID (СРЕДНИЙ)

Случайные 16-битные ID быстро коллизируют (парадокс дней рождения: ≈300 сессий → 50% риск).

**Решение:** выделять ID последовательно или из списка свободных; отклонять
переиспользование живых ID.

#### Проблема №7 — Не описана устойчивость к активному зондированию (СРЕДНИЙ)

Если сервер не отвечает корректно на обычные DNS-запросы, активный зонд опознает
в нём не-резолвер.

**Решение:** сервер должен работать как настоящий рекурсивный/форвардящий резолвер
для нетуннельных запросов и раскрывать туннельное поведение только после аутентификации.

### 6. Реалистичные ожидания по скрытности

**DoTVPN не заявляет неотличимость.** DNS-туннелирование — зрелая область детектирования.
Сигналы, которые переживают маскировку спецификации:

- Высокоэнтропийные длинные машинно-сгенерированные метки QNAME
- Повышенный объём TXT-запросов к одной зоне
- Нетипичные для DNS соотношение запрос/ответ и асимметрия объёмов
- Долгоживущие DoT-соединения с высокой частотой сообщений
- Отсутствие естественного распределения популярности доменов реального браузинга
- Подключение к резолверу, не являющемуся известным публичным провайдером

Генератор шума и шейпинг **повышают стоимость** наивной классификации, но не побеждают
мотивированного противника со статистическими моделями и активным зондированием.
Реализаторы **не должны** рекламировать протокол как гарантированно обходящий
какую-либо конкретную систему.

### 7. Чек-лист аудита

**Криптография**
- [ ] Метки HKDF точно соответствуют спецификации; ключи разделены по назначению и направлению
- [ ] Уникальность nonce доказана на всём жизненном цикле ключа (включая reconnect и rekey)
- [ ] AEAD-тег проверяется до разбора; сравнение в постоянном времени
- [ ] Ключевой материал не попадает в логи, дампы и swap (где возможно)
- [ ] PQ из поддерживаемой аудируемой библиотеки — никакой самописной криптографии

**Парсинг и автомат состояний**
- [ ] DNS-парсер зафаззен битыми/обрезанными/враждебными входами
- [ ] Лимит переходов по указателям сжатия соблюдается
- [ ] Все поля длины/счётчиков проверяются до выделения памяти
- [ ] Буферы сборки ограничены по фреймам, байтам и времени
- [ ] Завершение сессии освобождает всё состояние; нет утечек при churn

**Транспорт**
- [ ] Проверка сертификата включена по умолчанию; pinning опционален и задокументирован
- [ ] Минимум TLS 1.3 соблюдается; ALPN проверяется
- [ ] Поведение при даунгрейде/зондировании безопасно (fail closed)

**Анализ трафика**
- [ ] Разбор pcap подтверждает валидную структуру DNS в каждом сообщении
- [ ] Padding через EDNS(0), а не дописанные байты
- [ ] Измеренные оверхед и скорость честно опубликованы
- [ ] Нет детектируемого plaintext-маркера в начале соединения (Проблема №2)

**Эксплуатация**
- [ ] Обращение с PSK: без plaintext-логов, безопасное хранение, процедура ротации
- [ ] Rate limiting и защита от злоупотребления на стороне сервера
- [ ] Kill-switch / fail-closed при потере туннеля
- [ ] Мониторинг CVE зависимостей и политика обновлений

### 8. Рекомендуемое тестирование

| Тест | Цель |
|------|------|
| Фаззинг (DNS + фрейминг) | Безопасность памяти, устойчивость парсера |
| Негативные крипто-тесты | Ошибка тега, детект повтора nonce, корректность rekey |
| pcap на соответствие | Валидность DoT/DNS, ALPN, префиксы длины |
| Сравнение с базовой линией | Статистическая дистанция до реального DoT |
| Симуляция активного зонда | Ведёт ли себя сервер как резолвер? |
| Длительный soak | Переполнение seq, rekey, рост памяти, churn сессий |
| Interop | Обмен трафиком между двумя независимыми реализациями |

### 9. Сообщения о проблемах

- **Проблемы спецификации** (неоднозначности, противоречия, дефекты конструкции):
  сообщать автору спецификации (**LinLLC**) в репозиторий спецификации:
  `<добавить ссылку>`.
- **Уязвимости реализации**: сообщать автору этой реализации. **LinLLC** не может
  исправлять, поддерживать или отвечать за сторонний код.

### 10. Отказ от ответственности

Документ — анализ уровня проектирования черновой спецификации, автор **LinLLC**.
Это **не** гарантия безопасности, не сертификация и не отчёт об аудите. Официальной
реализации не существует. Сторонние реализации приветствуются, но их безопасность —
целиком ответственность их авторов. Пользователи обязаны соблюдать применимое
законодательство своей юрисдикции.