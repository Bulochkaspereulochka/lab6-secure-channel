"""Консольний клієнт: встановлює захищений канал із сервером і надсилає зашифровані повідомлення."""
import json
import os
import sys
import uuid

import httpx

from crypto_common import AesKey, AesService, RsaService

SERVER_URL = os.environ.get("SERVER_URL", "http://localhost:8000")

rsa_service = RsaService()
aes_service = AesService()


def send_secure_message(http: httpx.Client, message: str) -> tuple[str, str, str]:
    # a. Отримати публічний ключ сервера (номер пари приходить у заголовку x-rsa-id)
    r = http.get("/api/crypto-keys/rsa-public-key")
    r.raise_for_status()
    rsa_id = r.headers["x-rsa-id"]
    public_key = r.json()["publicKey"]

    # b. Створити секретний ключ і вектор ініціалізації для AES
    aes_key = aes_service.generate_secret_key()
    # c. Створити номер сесії
    session_id = str(uuid.uuid4())

    # d. Зашифрувати дані сесії публічним RSA-ключем і надіслати на сервер
    payload = json.dumps({"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv})
    r = http.post("/api/secure-channel/session",
                  json={"data": rsa_service.encrypt(public_key, payload)},
                  headers={"x-rsa-id": rsa_id})
    r.raise_for_status()  # e. сервер підтвердив, що зберіг ключ

    # f. Зашифрувати повідомлення AES і надіслати з заголовком x-session-id
    r = http.post("/api/secure-channel/message",
                  json={"data": aes_service.encrypt(aes_key, message)},
                  headers={"x-session-id": session_id})
    r.raise_for_status()

    # h. Розшифрувати відповідь сервера (тим самим ключем, але з новим IV, який прийшов у відповіді)
    body = r.json()
    answer = aes_service.decrypt(AesKey(key=aes_key.key, iv=body["iv"]), body["data"])
    return rsa_id, session_id, answer


def main() -> None:
    print(f"Сервер: {SERVER_URL}. Для виходу введіть порожній рядок або exit.")
    with httpx.Client(base_url=SERVER_URL, timeout=10) as http:
        while True:
            try:
                message = input("\nВведіть повідомлення: ")
            except (EOFError, KeyboardInterrupt):
                break
            if message.strip() in ("", "exit"):
                break
            try:
                rsa_id, session_id, answer = send_secure_message(http, message)
            except httpx.HTTPError as exc:
                print(f"Помилка зв'язку з сервером: {exc}", file=sys.stderr)
                continue
            print(f"RSA-ключ №: {rsa_id}")
            print(f"Сесія: {session_id}")
            print(f"Відповідь сервера: {answer}")
    print("Роботу завершено.")


if __name__ == "__main__":
    main()
