# DoTVPN

**Protocol specification · Спецификация протокола**  
Version 1.0 · December 3, 2026 · Status: **Draft / Specification Only**  
**Author: LinLLC**

[English](#english) · [Русский](#русский)

---

<a name="english"></a>
## English

### What is DoTVPN?

DoTVPN is a **concept** for a post-quantum proxy protocol that carries payload inside
legitimate-looking DNS traffic over TLS (DoT, RFC 7858, port 853). It is designed as an
independent alternative to VLESS/Trojan-style proxies, with an emphasis on traffic
camouflage and post-quantum key exchange.

### Project status

| Artifact | Status |
|----------|--------|
| Protocol specification | ✅ Exists (this repository, authored by **LinLLC**) |
| Official client | ❌ Not created by the author |
| Official core | ❌ Not created by the author |
| Official server | ❌ Not created by the author |
| Official builds / binaries / CI | ❌ Not created by the author |
| **Third-party implementations** | ✅ **Welcomed and encouraged** |

> This project publishes a **specification only**. Anyone may implement it.
> See `IMPLEMENTATION.md` for a conformance checklist and `SECURITY.md` for the
> threat model and **known open issues**.

### Key ideas

- **Transport:** TCP/853 + TLS 1.3, ALPN `do-t` — the standard DNS-over-TLS profile
- **Encapsulation:** payload hidden in valid DNS wire-format messages (RFC 1035) —
  Base32 in QNAME for uplink, TXT/A/AAAA records for downlink
- **Post-quantum:** hybrid `X25519MLKEM768` key exchange, HKDF-SHA256, AES-256-GCM
- **Camouflage:** SNI pool rotation, decoy DNS queries ("noise"), padding, traffic shaping
- **Multiplexing:** many logical sessions over one TLS connection
- **Configuration:** `dotvpn://` URI, strictly RFC 3986 compliant

### Protocol stack

```
Application (SOCKS5 / HTTP / TUN)
Proxy header (target host/port)
AEAD (AES-256-GCM)
Framing (session id / seq / flags)
DNS wire format (RFC 1035)
DoT length prefix (RFC 7858)
TLS 1.3 (X25519MLKEM768)
TCP :853
```

### Configuration example

```
dotvpn://pq-secret-key-9a8b7c@dns.example.com:853?enc=x25519mlkem768&sni=dns.example.com,resolver.example.net&alpn=do-t&qtype=TXT&mtu=120&padding=random&noise=10#MyProfile
```

### Documents

| File | Description |
|------|-------------|
| `SPECIFICATION.en.md` | Full protocol specification (English) |
| `SPECIFICATION.ru.md` | Full protocol specification (Russian) |
| `IMPLEMENTATION.md` | Conformance checklist for third-party implementers |
| `SECURITY.md` | Threat model, open issues, audit recommendations |

### Honest limitations

- **Stealth is a design goal, not a guarantee.** DNS tunneling is a well-studied,
  detectable pattern. See `SECURITY.md`.
- **Low throughput / high overhead.** DNS encapsulation + Base32 + shaping are expensive.
- **Several unresolved design issues** are documented in `SECURITY.md` (SNI vs. certificate
  validation, nonce reuse on sequence wrap, handshake framing, padding legality).
  Read them **before** implementing.

### License

Documentation authored by **LinLLC**. Distributed under **CC BY-SA 4.0**.
The author is not responsible for third-party implementations, their security,
or how they are used.

---

<a name="русский"></a>
## Русский

### Что такое DoTVPN?

DoTVPN — это **концепт** постквантового прокси-протокола, который передаёт полезную
нагрузку внутри трафика, выглядящего как легитимный DNS поверх TLS (DoT, RFC 7858,
порт 853). Спроектирован как самостоятельная альтернатива прокси типа VLESS/Trojan
с упором на маскировку трафика и постквантовый обмен ключами.

### Статус проекта

| Артефакт | Статус |
|----------|--------|
| Спецификация протокола | ✅ Существует (этот репозиторий, автор — **LinLLC**) |
| Официальный клиент | ❌ Автором не создаётся |
| Официальное ядро | ❌ Автором не создаётся |
| Официальный сервер | ❌ Автором не создаётся |
| Официальные сборки / бинарники / CI | ❌ Автором не создаётся |
| **Сторонние реализации** | ✅ **Приветствуются** |

> Проект публикует **только спецификацию**. Реализовать её может любой желающий.
> Чек-лист соответствия — в `IMPLEMENTATION.md`, модель угроз и **известные
> нерешённые проблемы** — в `SECURITY.md`.

### Ключевые идеи

- **Транспорт:** TCP/853 + TLS 1.3, ALPN `do-t` — стандартный профиль DNS-over-TLS
- **Инкапсуляция:** данные внутри валидных DNS-сообщений (RFC 1035) — Base32 в QNAME
  для uplink, записи TXT/A/AAAA для downlink
- **Постквантовость:** гибридный обмен `X25519MLKEM768`, HKDF-SHA256, AES-256-GCM
- **Маскировка:** ротация пула SNI, ложные DNS-запросы («шум»), padding, traffic shaping
- **Мультиплексирование:** множество логических сессий в одном TLS-соединении
- **Конфигурация:** URI `dotvpn://`, строго по RFC 3986

### Стек протокола

```
Приложение (SOCKS5 / HTTP / TUN)
Прокси-заголовок (целевой host/port)
AEAD (AES-256-GCM)
Фрейминг (session id / seq / flags)
DNS wire format (RFC 1035)
Префикс длины DoT (RFC 7858)
TLS 1.3 (X25519MLKEM768)
TCP :853
```

### Пример конфигурации

```
dotvpn://pq-secret-key-9a8b7c@dns.example.com:853?enc=x25519mlkem768&sni=dns.example.com,resolver.example.net&alpn=do-t&qtype=TXT&mtu=120&padding=random&noise=10#MyProfile
```

### Документы

| Файл | Описание |
|------|----------|
| `SPECIFICATION.en.md` | Полная спецификация протокола (английский) |
| `SPECIFICATION.ru.md` | Полная спецификация протокола (русский) |
| `IMPLEMENTATION.md` | Чек-лист соответствия для сторонних разработчиков |
| `SECURITY.md` | Модель угроз, открытые проблемы, рекомендации по аудиту |

### Честные ограничения

- **Скрытность — цель проектирования, а не гарантия.** DNS-туннелирование — хорошо
  изученный и детектируемый паттерн. См. `SECURITY.md`.
- **Низкая пропускная способность / высокий оверхед.** DNS-инкапсуляция + Base32 +
  шейпинг дорого стоят.
- **Ряд нерешённых проблем проектирования** описан в `SECURITY.md` (SNI vs. проверка
  сертификата, повторное использование nonce при переполнении счётчика, фрейминг
  рукопожатия, легальность padding). Прочитайте их **до** начала реализации.

### Лицензия

Документация, автор **LinLLC**. Распространяется под лицензией **CC BY-SA 4.0**.
Автор не несёт ответственности за сторонние реализации, их безопасность
и способы использования.