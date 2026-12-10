import base64
import binascii
import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

from crypto_common import AesKey, AesService, RsaService
from server.storage import InMemoryStorage

INITIAL_KEY_PAIRS = 10
AES_KEY_BYTES = 32  # AES-256
AES_IV_BYTES = 16   # розмір блоку AES
# Часовий пояс для часу отримання (у Docker-контейнері за замовчуванням був би UTC)
SERVER_TZ = ZoneInfo(os.environ.get("SERVER_TZ", "Europe/Kyiv"))

storage = InMemoryStorage()
rsa_service = RsaService()
aes_service = AesService()


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Під час старту сервер очищає сховище, генерує 10 пар RSA-ключів і зберігає їх у пам'яті
    storage.clear()
    for _ in range(INITIAL_KEY_PAIRS):
        storage.add_rsa_keys(rsa_service.generate_crypto_keys())
    yield


app = FastAPI(
    title="Lab 6 Secure Channel API",
    description="Web API для обміну зашифрованими повідомленнями (RSA + AES).",
    version="1.0.0",
    lifespan=lifespan,
)


class KeyIdResponse(BaseModel):
    id: int


class PublicKeyResponse(BaseModel):
    id: int
    publicKey: str


class EncryptedData(BaseModel):
    data: str


class EncryptedAnswer(BaseModel):
    data: str
    iv: str


class SessionAck(BaseModel):
    sessionId: str
    status: str


def _check_b64_length(value: str, expected: int, name: str) -> None:
    """Перевіряє, що значення є коректним base64 потрібної довжини (у байтах)."""
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise ValueError(f"{name} не є коректним base64")
    if len(raw) != expected:
        raise ValueError(f"{name} має бути {expected} байтів, отримано {len(raw)}")


@app.post("/api/crypto-keys/generate/rsa-keys", response_model=KeyIdResponse, tags=["crypto-keys"],
          responses={400: {"description": "Помилка генерації ключів"}})
def generate_rsa_keys():
    """Генерує пару RSA-ключів, зберігає її в пам'яті та повертає ідентифікатор."""
    try:
        keys = rsa_service.generate_crypto_keys()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Не вдалося згенерувати ключі: {exc}")
    return KeyIdResponse(id=storage.add_rsa_keys(keys))


@app.get("/api/crypto-keys/rsa-public-key/{key_id}", response_model=str, tags=["crypto-keys"],
         responses={404: {"description": "Пари ключів з таким id немає"}})
def get_rsa_public_key(key_id: int, response: Response):
    """Повертає публічний ключ (base64) за ідентифікатором пари."""
    keys = storage.get_rsa_keys(key_id)
    if keys is None:
        raise HTTPException(status_code=404, detail=f"Пари ключів з id={key_id} не знайдено")
    response.headers["x-rsa-id"] = str(key_id)
    return keys.public_key


@app.get("/api/crypto-keys/rsa-public-key", response_model=PublicKeyResponse, tags=["secure-channel"])
def get_random_rsa_public_key(response: Response):
    """Повертає публічний ключ випадково обраної пари; її номер передається в заголовку x-rsa-id."""
    key_id = storage.random_rsa_id()
    response.headers["x-rsa-id"] = str(key_id)
    return PublicKeyResponse(id=key_id, publicKey=storage.get_rsa_keys(key_id).public_key)


@app.post("/api/secure-channel/session", response_model=SessionAck, tags=["secure-channel"],
          responses={400: {"description": "Дані не вдалося розшифрувати або вони некоректні"},
                     404: {"description": "Невідомий x-rsa-id"},
                     409: {"description": "Сесія з таким id уже існує"}})
def create_session(body: EncryptedData, x_rsa_id: int = Header(...)):
    """Приймає зашифровані публічним RSA-ключем дані сесії (id сесії, AES-ключ, IV) і зберігає їх."""
    keys = storage.get_rsa_keys(x_rsa_id)
    if keys is None:
        raise HTTPException(status_code=404, detail=f"Пари ключів з id={x_rsa_id} не знайдено")
    try:
        payload = json.loads(rsa_service.decrypt(keys.private_key, body.data))
    except Exception:
        raise HTTPException(status_code=400, detail="Не вдалося розшифрувати дані сесії")
    try:
        session_id = str(uuid.UUID(str(payload["sessionId"])))
        _check_b64_length(payload["key"], AES_KEY_BYTES, "key")
        _check_b64_length(payload["iv"], AES_IV_BYTES, "iv")
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=f"У даних сесії немає поля {exc}")
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail=f"Некоректні дані сесії: {exc}")
    if not storage.save_session(session_id, AesKey(key=payload["key"], iv=payload["iv"])):
        raise HTTPException(status_code=409, detail=f"Сесія {session_id} уже існує")
    return SessionAck(sessionId=session_id, status="stored")


@app.post("/api/secure-channel/message", response_model=EncryptedAnswer, tags=["secure-channel"],
          responses={400: {"description": "Не вдалося розшифрувати повідомлення"},
                     404: {"description": "Невідома сесія"}})
def send_message(body: EncryptedData, x_session_id: str = Header(...)):
    """Розшифровує повідомлення AES-ключем сесії, додає час отримання і повертає відповідь,
    зашифровану тим самим ключем, але з новим вектором ініціалізації (IV повертається у відповіді)."""
    aes_key = storage.get_session(x_session_id)
    if aes_key is None:
        raise HTTPException(status_code=404, detail=f"Сесію {x_session_id} не знайдено")
    try:
        text = aes_service.decrypt(aes_key, body.data)
    except Exception:
        raise HTTPException(status_code=400, detail="Не вдалося розшифрувати повідомлення")
    received = datetime.now(SERVER_TZ).strftime("%Y-%m-%d %H:%M:%S")
    answer = f"{text}. Received: {received}"
    # Новий IV для відповіді, щоб не шифрувати два повідомлення однаковими ключем і IV
    answer_key = AesKey(key=aes_key.key, iv=aes_service.generate_secret_key().iv)
    return EncryptedAnswer(data=aes_service.encrypt(answer_key, answer), iv=answer_key.iv)
