# hcrypto — ПР №3-4 «Реалізація симетричного/асиметричного шифрування»

Виконав: Терещенко Валентин Володимирович, група БІКСб12340.д

Консольний криптомодуль на Python (`cryptography`): AES (GCM, CCM, CBC+HMAC, CTR+HMAC) з безпечним
зберіганням і ротацією ключів, RSA / ECC (шифрування, цифровий підпис, PEM), гібридне шифрування
для одного чи кількох одержувачів із підписом відправника, вимірювання продуктивності, журнал подій.

## Встановлення та запуск
```bash
python -m pip install -r requirements.txt
python app.py                                  # інтерактивне меню
python -m unittest discover -s tests -v        # 14 автотестів
python benchmark.py                            # вимірювання -> outputs/
python errors_demo.py                          # 25 виняткових ситуацій
```

## Структура
```
hcrypto/symmetric.py   AES: 4 режими, контейнер, сховище ключів (scrypt + AES-GCM wrap), ротація
hcrypto/asymmetric.py  RSA-OAEP/PSS, ECIES, ECDSA, Ed25519, X25519; PEM PKCS#8 (PBES2, 600 000 ітерацій)
hcrypto/hybrid.py      гібридна схема: AES-256-GCM + RSA-OAEP / ECDH-ES+A256KW, кілька одержувачів, підпис
hcrypto/audit.py       журнал JSON Lines з геш-ланцюжком і підсумком інцидентів
app.py                 меню та команди
benchmark.py           заміри AES / RSA / ECC / гібрид (CSV, JSON, графіки)
errors_demo.py         обробка виняткових ситуацій
tests/test_hcrypto.py  автотести
```

## Приклад обміну Аліса → Боб
```bash
python app.py keygen --alg rsa-3072 --name bob   --dir bob      # Боб
python app.py keygen --alg ed25519  --name alice --dir alice    # Аліса
cp bob/bob_pub.pem alice/ && cp alice/alice_pub.pem bob/          # обмін ПУБЛІЧНИМИ ключами
python app.py hybrid-enc --to alice/bob_pub.pem --in data/report.txt -o transfer/report.hch --sign-with alice/alice_priv.pem
python app.py hybrid-dec --priv bob/bob_priv.pem --in transfer/report.hch -o bob/report.txt --from bob/alice_pub.pem
```

## Генерування ключів AES і ротація
1. Ключ — `secrets.token_bytes` (CSPRNG ОС), 128/192/256 біт.
2. Salt 16 Б (CSPRNG) → scrypt(N=2^16, r=8, p=1) → KEK 256 біт.
3. Ключ обгортається AES-256-GCM під KEK; AAD — незмінні метадані (key_id, мітка, розмір, дати, ліміт, KDF).
4. У keystore.json — лише обгорнутий ключ і метадані; лічильник і стан захищені HMAC.
5. Ротація: після 50 шифрувань або 30 днів шифрування блокується (`KeyPolicyError`), з 80 % — попередження;
   `rotate` створює новий ключ, старий → `retired` (тільки розшифрування). Nonce/IV щоразу нові.

Демонстраційний код — не для продуктивного використання без аудиту.
