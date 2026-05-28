import base64
import logging
import os
import secrets
import time
from typing import Dict
from flask import Flask, jsonify, request
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Устанавливаем уровень логирования из переменной окружения, по умолчанию INFO
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

# Создаем объект Flask для работы с сервером
app = Flask(__name__)
log = logging.getLogger("eds-server")
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),  # Устанавливаем уровень логирования
    format="%(asctime)s %(levelname)s %(name)s - %(message)s",  # Формат вывода логов
)

# Словарь для хранения публичных ключей клиентов
clients: Dict[str, object] = {}  # client_id -> public key object


# Функция для генерации новых RSA ключей (приватного и публичного) при старте сервера
def generate_new_server_keys():
    # Генерация нового приватного ключа RSA
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # Генерация публичного ключа из приватного
    pub = priv.public_key()

    return priv, pub


# Генерация ключей для сервера при старте
SERVER_PRIV_KEY, SERVER_PUB_KEY = generate_new_server_keys()


# Функция для подписания сообщения с использованием приватного ключа сервера
def sign(private_key, message_bytes: bytes) -> bytes:
    return private_key.sign(
        message_bytes,
        padding.PSS(  # Используем схему PSS для подписи
            mgf=padding.MGF1(hashes.SHA256()),  # Маскировка с использованием алгоритма SHA-256
            salt_length=padding.PSS.MAX_LENGTH,  # Длина соли для защиты от атак
        ),
        hashes.SHA256(),  # Алгоритм хеширования
    )


# Функция для проверки подписи с использованием публичного ключа клиента
def verify(public_key, message_bytes: bytes, signature: bytes) -> bool:
    try:
        # Проверяем подпись
        public_key.verify(
            signature,
            message_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),  # Маскировка
                salt_length=padding.PSS.MAX_LENGTH,  # Длина соли
            ),
            hashes.SHA256(),  # Хеширование с использованием SHA-256
        )
        return True  # Подпись верна
    except InvalidSignature:
        return False  # Подпись неверна


# Маршрут для проверки состояния сервера (здоровья)
@app.get("/health")
def health():
    return jsonify({"status": "ok", "time": int(time.time())})


# Маршрут для получения публичного ключа сервера
@app.get("/server_pubkey")
def server_pubkey():
    # Преобразуем публичный ключ в формат PEM
    pem = SERVER_PUB_KEY.public_bytes(
        encoding=serialization.Encoding.PEM,  # Формат PEM
        format=serialization.PublicFormat.SubjectPublicKeyInfo,  # Формат публичного ключа
    ).decode("utf-8")  # Преобразуем в строку
    return jsonify({"public_key_pem": pem})


# Маршрут для регистрации публичного ключа клиента на сервере
@app.post("/register_client_key")
def register_client_key():
    # Получаем данные из тела запроса
    payload = request.get_json(force=True, silent=False) or {}
    client_id = str(payload.get("client_id", "")).strip()
    public_key_pem = str(payload.get("public_key_pem", "")).strip()

    # Проверка обязательных полей
    if not client_id:
        return jsonify({"ok": False, "error": "client_id is required"}), 400
    if not public_key_pem:
        return jsonify({"ok": False, "error": "public_key_pem is required"}), 400

    try:
        # Загружаем публичный ключ из формата PEM
        key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except Exception as e:
        return jsonify({"ok": False, "error": f"invalid public key: {e}"}), 400

    # Сохраняем публичный ключ клиента в словарь
    clients[client_id] = key
    log.info("Registered client public key: client_id=%s", client_id)
    return jsonify({"ok": True})


# Маршрут для верификации подписи сообщения клиента
@app.post("/verify_client_message")
def verify_client_message():
    payload = request.get_json(force=True, silent=False) or {}
    client_id = str(payload.get("client_id", "")).strip()
    message = str(payload.get("message", ""))
    signature_b64 = str(payload.get("signature_b64", "")).strip()

    # Проверка обязательных полей
    if not client_id:
        return jsonify({"ok": False, "error": "client_id is required"}), 400
    if client_id not in clients:
        return jsonify({"ok": False, "error": f"unknown client_id: {client_id}"}), 404
    if signature_b64 == "":
        return jsonify({"ok": False, "error": "signature_b64 is required"}), 400

    try:
        # Декодируем подпись из base64
        signature = base64.b64decode(signature_b64.encode("utf-8"), validate=True)
    except Exception:
        return jsonify({"ok": False, "error": "signature_b64 is not valid base64"}), 400

    # Проверяем подпись
    is_valid = verify(clients[client_id], message.encode("utf-8"), signature)
    log.info("Scenario1 verify: client_id=%s valid=%s message_len=%d", client_id, is_valid, len(message))
    return jsonify({"ok": True, "valid": is_valid})


# Маршрут для генерации подписанного сервером сообщения
@app.get("/serversigned_message")
def serversigned_message():
    # Генерируем случайное сообщение
    msg = f"server-msg:{secrets.token_hex(16)}"
    # Подписываем сообщение сервером
    sig = sign(SERVER_PRIV_KEY, msg.encode("utf-8"))
    log.info("Scenario2 issue: message_len=%d", len(msg))
    # Возвращаем сообщение и подпись
    return jsonify(
        {
            "message": msg,
            "signature_b64": base64.b64encode(sig).decode("utf-8"),
        }
    )

# Основной запуск сервера
if __name__ == "__main__":
    # Запуск Flask-приложения на всех интерфейсах контейнера
    app.run(host="0.0.0.0", port=5000, debug=False)
