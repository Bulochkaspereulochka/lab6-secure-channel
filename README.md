# Лабораторна робота №6: розподілена система із шифрованим каналом

Клієнт (консольний додаток) і сервер (Web API) обмінюються повідомленнями,
зашифрованими за схемою RSA (передача ключа сесії) + AES (шифрування повідомлень).

## Структура

| Папка | Що містить |
|---|---|
| `crypto_common/` | спільна бібліотека: `RsaService`, `AesService`, моделі `RsaKeys`, `AesKey` |
| `server/` | Web API на FastAPI, сховище в пам'яті |
| `client/` | консольний клієнт |
| `tests/` | юніт-тести (pytest) |
| `Dockerfile` | контейнер для сервера |
| `.github/workflows/ci.yml` | CI: встановлення залежностей, тести, збірка Docker-образу |

## Ендпоінти

| Метод | Адреса | Опис |
|---|---|---|
| POST | `/api/crypto-keys/generate/rsa-keys` | генерує пару RSA-ключів, повертає її `id` (400 при помилці) |
| GET | `/api/crypto-keys/rsa-public-key/{id}` | публічний ключ (base64) за `id` (404, якщо немає) |
| GET | `/api/crypto-keys/rsa-public-key` | публічний ключ випадкової пари, номер у заголовку `x-rsa-id` |
| POST | `/api/secure-channel/session` | дані сесії, зашифровані RSA (заголовок `x-rsa-id`) |
| POST | `/api/secure-channel/message` | повідомлення, зашифроване AES (заголовок `x-session-id`) |

Документація OpenAPI (Swagger): `http://localhost:8000/docs`.

## Запуск (усі команди з кореня проєкту)

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt

pytest -v                                    # тести
uvicorn server.main:app --port 8000          # сервер
python -m client.client                      # клієнт (в іншому вікні терміналу)
```

## Docker

```bash
docker build -t lab6-server .
docker run --rm -p 8000:8000 lab6-server
```
