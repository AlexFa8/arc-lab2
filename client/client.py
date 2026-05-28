import base64
import os
import sys
import time
import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Устанавливаем URL сервера, по умолчанию "http://server:5000", если не указано
SERVER_URL = os.environ.get("SERVER_URL", "http://server:5000").rstrip("/")

# Устанавливаем уникальный идентификатор клиента (по умолчанию "client-1")
CLIENT_ID = os.environ.get("CLIENT_ID", "client-1")

# Функция для генерации новых ключей RSA
def generate_new_keys():
    # Генерируем закрытый ключ и извлекаем открытый ключ
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()

    # Возвращаем пару ключей
    return priv, pub

# Функция для подписания сообщения с помощью закрытого ключа
def sign(private_key, message_bytes: bytes) -> bytes:
    return private_key.sign(
        message_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

# Функция для проверки подписи сообщения с помощью открытого ключа
def verify(public_key, message_bytes: bytes, signature: bytes) -> bool:
    try:
        # Проверяем подпись
        public_key.verify(
            signature,
            message_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False

# Функция для отправки запроса с повторной попыткой в случае неудачи
def request_with_retry(
    method: str,
    path: str,
    session: requests.Session,
    *,
    json_body=None,
    timeout_s: float = 5.0,
    attempts: int = 12,
    base_delay_s: float = 0.4,
):
    # Строим URL для запроса
    url = f"{SERVER_URL}{path}"
    last_exc = None
    # Пытаемся несколько раз выполнить запрос с увеличением времени задержки
    for i in range(1, attempts + 1):
        try:
            resp = session.request(method, url, json=json_body, timeout=timeout_s)
            return resp
        except Exception as e:
            last_exc = e
            delay = min(3.0, base_delay_s * (1.4 ** (i - 1)))  # Задержка растет с каждой попыткой
            print(f"[retry {i}/{attempts}] cannot reach server ({e}); sleep {delay:.1f}s", flush=True)
            time.sleep(delay)
    # Если все попытки неудачны, выбрасываем исключение
    raise RuntimeError(f"Server unreachable after {attempts} attempts: {last_exc}")

# Функция для регистрации публичного ключа клиента на сервере
def register_pubkey(session: requests.Session, client_pub_pem: str) -> None:
    resp = request_with_retry(
        "POST",
        "/register_client_key",
        session,
        json_body={"client_id": CLIENT_ID, "public_key_pem": client_pub_pem},
    )
    # Проверяем успешность регистрации
    if resp.status_code != 200:
        raise RuntimeError(f"register failed: {resp.status_code} {resp.text}")
    data = resp.json()
    if not data.get("ok"):
        raise RuntimeError(f"register failed: {data}")
    print(f"[ok] client public key registered as '{CLIENT_ID}'", flush=True)

# Функция для получения публичного ключа сервера
def get_server_pubkey(session: requests.Session):
    resp = request_with_retry("GET", "/server_pubkey", session)
    resp.raise_for_status()  # Проверяем успешность ответа
    pem = resp.json()["public_key_pem"].encode("utf-8")
    return serialization.load_pem_public_key(pem)

# Сценарий 1: клиент подписывает сообщение, сервер проверяет подпись
def scenario1_send_message(session: requests.Session):
     # Генерируем новые ключи для клиента
    client_priv, client_pub = generate_new_keys()
    # Преобразуем публичный ключ в PEM формат
    client_pub_pem = client_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    # Ожидаем от сервера и регистрируем публичный ключ клиента (для сценария 1)
    register_pubkey(session, client_pub_pem)

    # Запрашиваем у клиента сообщение для отправки
    msg = input("Введите сообщение для отправки на сервер: ").strip()
    if msg == "":
        print("Пустое сообщение не отправлено.", flush=True)
        return

    # Подписываем сообщение
    sig = sign(client_priv, msg.encode("utf-8"))
    sig_b64 = base64.b64encode(sig).decode("utf-8")

    # Отправляем сообщение и подпись на сервер для верификации
    resp = request_with_retry(
        "POST",
        "/verify_client_message",
        session,
        json_body={"client_id": CLIENT_ID, "message": msg, "signature_b64": sig_b64},
    )
    # Проверяем ответ от сервера
    if resp.status_code != 200:
        print(f"[error] server response: {resp.status_code} {resp.text}", flush=True)
        return

    data = resp.json()
    valid = bool(data.get("valid"))
    print(f"Результат верификации подписи сервером: {'OK (подпись верна)' if valid else 'FAIL (подпись НЕ верна)'}", flush=True)

# Сценарий 2: сервер подписывает сообщение, клиент проверяет подпись
def scenario2_get_message(session: requests.Session):    
    # Получаем публичный ключ сервера (для сценария 2)
    server_pub = get_server_pubkey(session)

    # Запрашиваем подписанное сервером сообщение
    resp = request_with_retry("GET", "/serversigned_message", session)
    resp.raise_for_status()  # Проверяем успешность ответа
    data = resp.json()

    # Извлекаем сообщение и подпись
    msg = data["message"]
    sig = base64.b64decode(data["signature_b64"].encode("utf-8"), validate=True)

    # Проверяем подпись с использованием публичного ключа сервера
    valid = verify(server_pub, msg.encode("utf-8"), sig)
    print(f"Получено сообщение от сервера: {msg}", flush=True)
    print(f"Результат проверки подписи клиентом: {'OK (подпись верна)' if valid else 'FAIL (подпись НЕ верна)'}", flush=True)

# Основная функция
def main():
    # Создаем сессию для HTTP запросов
    session = requests.Session()

    # Главное меню для пользователя
    while True:
        print("\nВыберите действие:", flush=True)
        print("  1 — отправить сообщение серверу (клиент подписывает, сервер проверяет) [сценарий 1]", flush=True)
        print("  2 — получить сообщение от сервера (сервер подписывает, клиент проверяет) [сценарий 2]", flush=True)
        print("  0 — выход", flush=True)

        # Ввод выбора пользователем
        choice = input("> ").strip()
        if choice == "1":
            scenario1_send_message(session)
        elif choice == "2":
            scenario2_get_message(session)
        elif choice == "0":
            print("Выход.", flush=True)
            return
        else:
            print("Неизвестная команда. Введите 1, 2 или 0.", flush=True)

# Запуск основной функции
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nОстановлено пользователем.", flush=True)
        sys.exit(0)
