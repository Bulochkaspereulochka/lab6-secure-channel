import random
import threading

from crypto_common import AesKey, RsaKeys


class InMemoryStorage:
    """Сховище в пам'яті: пари RSA-ключів (за числовим id) і AES-ключі сесій (за id сесії)."""

    def __init__(self):
        self._lock = threading.Lock()
        self.clear()

    def clear(self) -> None:
        """Очищає сховище (викликається під час кожного старту сервера)."""
        with self._lock:
            self._rsa_keys: dict[int, RsaKeys] = {}
            self._next_id = 1
            self._sessions: dict[str, AesKey] = {}

    def add_rsa_keys(self, keys: RsaKeys) -> int:
        with self._lock:
            key_id = self._next_id
            self._rsa_keys[key_id] = keys
            self._next_id += 1
            return key_id

    def get_rsa_keys(self, key_id: int) -> RsaKeys | None:
        return self._rsa_keys.get(key_id)

    def random_rsa_id(self) -> int:
        return random.choice(list(self._rsa_keys))

    def save_session(self, session_id: str, aes_key: AesKey) -> bool:
        """Зберігає сесію. Повертає False, якщо сесія з таким id вже існує (її ключ не перезаписується)."""
        with self._lock:
            if session_id in self._sessions:
                return False
            self._sessions[session_id] = aes_key
            return True

    def get_session(self, session_id: str) -> AesKey | None:
        return self._sessions.get(session_id)
