# Імітація TLS/SSL рукостискання

РГР з дисципліни «Безпека програмного забезпечення», КПІ ім. Ігоря Сікорського, ФІОТ.
Виконала: Мельник Анна, ІМ-32. Базовий варіант.

Клієнт і сервер — окремі процеси, що спілкуються по TCP. Після рукостискання всі дані (повідомлення чату, файли) йдуть захищеним каналом. Залежностей немає, лише вбудований модуль `crypto` Node.js (≥ 18).

## Рукостискання

```mermaid
sequenceDiagram
    participant C as Клієнт
    participant S as Сервер
    Note over S: генерує RSA-2048 (public/private)
    C->>S: 1. client_hello {random_c}
    S->>C: 2. server_hello {random_s, public_key}
    Note over C: 3. перевірка сертифіката — пропущено (базовий варіант)
    C->>S: 4. premaster: RSA-OAEP(public_key, 48 байт)
    Note over S: розшифровує premaster приватним ключем
    Note over C,S: 5. HKDF-SHA256(premaster, random_c ‖ random_s) → client_write_key, server_write_key
    C->>S: 6. finished: AES-GCM("готовий" + hash рукостискання)
    S->>C: 6. finished: AES-GCM("готовий" + hash рукостискання)
    Note over C,S: 7. захищений канал AES-256-GCM
    C->>S: chat / file (зашифровано)
    S->>C: chat (зашифровано)
```

| Крок | Реалізація |
|---|---|
| 1. ClientHello | 32 випадкові байти `random_c` |
| 2. ServerHello | 32 випадкові байти `random_s` + публічний ключ RSA-2048 (PEM) |
| 3. Автентифікація | пропущено, як дозволяє базовий варіант |
| 4. Premaster | 48 випадкових байт, RSA-OAEP (SHA-256) публічним ключем сервера |
| 5. Ключі сеансу | HKDF-SHA256, salt = `random_c ‖ random_s`, окремий ключ на кожен напрямок |
| 6. Finished | `{"готовий", sha256(усіх повідомлень рукостискання)}`, AES-256-GCM |
| 7. Канал | AES-256-GCM, nonce і AAD з номера повідомлення (захист від підміни, повтору, перестановки) |

## Запуск

```bash
node src/server.js                 # термінал 1
node src/client.js                 # термінал 2: інтерактивний чат, /file <шлях>, /quit
```

Інші режими клієнта:
```bash
node src/client.js --send "текст" --send "ще" --file files/report.txt   # надіслати і вийти
node src/client.js --trace --send "Привіт"                              # показати, що йде по TCP
node src/client.js --tamper --send "Переказати 100 грн"                 # змінити 1 біт шифротексту
```

Перехоплювач (проксі між клієнтом і сервером) показує, що бачить сторонній у мережі:
```bash
node src/sniffer.js                          # :4434 → :4433
node src/client.js --port 4434 --send "секрет"
```

## Файли
- `src/protocol.js` — формат повідомлень, RSA-OAEP, HKDF, transcript hash, `SecureChannel` (AES-256-GCM)
- `src/server.js` — сервер
- `src/client.js` — клієнт
- `src/sniffer.js` — перехоплювач трафіку
- `files/report.txt` — приклад текстового файлу для передачі
