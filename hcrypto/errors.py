"""Власні винятки. Повідомлення не містять секретів."""


class CryptoLabError(Exception):
    """Базовий виняток модуля."""


class ValidationError(CryptoLabError):
    """Некоректні вхідні дані чи параметри (розмір ключа, режим, шлях...)."""


class InvalidKeyFormatError(CryptoLabError):
    """Файл ключа має неправильний формат або тип ключа не підходить для операції."""


class BadPasswordError(CryptoLabError):
    """Неправильний пароль до ключа."""


class IntegrityError(CryptoLabError):
    """Перевірка тегу автентифікації / HMAC не пройдена: дані змінено або ключ не той."""


class InvalidFormatError(CryptoLabError):
    """Контейнер / пакет пошкоджено структурно."""


class NotRecipientError(CryptoLabError):
    """Пакет не містить обгорнутого ключа для цього приватного ключа."""


class SignatureError(CryptoLabError):
    """Цифровий підпис недійсний."""


class KeyPolicyError(CryptoLabError):
    """Операцію заборонено політикою життєвого циклу ключа (потрібна ротація)."""


class KeystoreError(CryptoLabError):
    """Сховище ключів відсутнє, пошкоджене або змінене поза застосунком."""
