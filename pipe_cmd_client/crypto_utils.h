#pragma once
#include <windows.h>
#include <vector>
#include <string>
#include <wincrypt.h>
#include <bcrypt.h>

class CryptoUtils {
public:
    // Генерация ключа и IV для сессии
    static bool GenerateSessionKey(DWORD keySize, std::vector<BYTE>& key, std::vector<BYTE>& hmacKey, std::vector<BYTE>& iv);

    // Шифрование данных
    static bool EncryptData(
        const std::vector<BYTE>& key,
        const std::vector<BYTE>& iv,
        const std::vector<BYTE>& data,
        std::vector<BYTE>& encrypted
    );

    // Дешифрование данных
    static bool DecryptData(
        const std::vector<BYTE>& key,
        const std::vector<BYTE>& iv,
        const std::vector<BYTE>& encrypted,
        std::vector<BYTE>& decrypted
    );

    // Генерация HMAC
    static bool GenerateHMAC(
        const std::vector<BYTE>& key,
        const std::vector<BYTE>& data,
        std::vector<BYTE>& hmac
    );

    // Проверка HMAC
    static bool VerifyHMAC(
        const std::vector<BYTE>& key,
        const std::vector<BYTE>& data,
        const std::vector<BYTE>& hmac
    );

    // Обертка для шифрования с аутентификацией
    static bool EncryptAndSign(
        const std::vector<BYTE>& encryptionKey,
        const std::vector<BYTE>& hmacKey,
        const std::vector<BYTE>& iv,
        const std::vector<BYTE>& data,
        std::vector<BYTE>& output
    );

    // Обертка для дешифрования с проверкой аутентификации
    static bool DecryptAndVerify(
        const std::vector<BYTE>& encryptionKey,
        const std::vector<BYTE>& hmacKey,
        const std::vector<BYTE>& iv,
        const std::vector<BYTE>& encryptedData,
        std::vector<BYTE>& output
    );

    // Генерация случайных данных
    static bool GenerateRandomBytes(size_t size, std::vector<BYTE>& output);
};