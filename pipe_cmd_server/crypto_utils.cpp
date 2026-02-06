#include "crypto_utils.h"
#include <vector>
#include <memory>
#include <iostream>
#include "crypt.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

bool CryptoUtils::GenerateSessionKey(DWORD keySize, std::vector<BYTE>& key, std::vector<BYTE>& hmacKey, std::vector<BYTE>& iv) {
    key.resize(keySize / 8);           // 256-bit = 32 bytes
    hmacKey.resize(keySize / 8);       // 256-bit HMAC key
    iv.resize(16);                     // AES block size = 16 bytes

    BCRYPT_ALG_HANDLE hAlg = NULL;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_RNG_ALGORITHM, NULL, 0);
    if (status != 0) {
        return false;
    }

    bool success = true;

    status = BCryptGenRandom(hAlg, key.data(), (ULONG)key.size(), 0);
    if (status != 0) success = false;

    if (success) {
        status = BCryptGenRandom(hAlg, hmacKey.data(), (ULONG)hmacKey.size(), 0);
        if (status != 0) success = false;
    }

    if (success) {
        status = BCryptGenRandom(hAlg, iv.data(), (ULONG)iv.size(), 0);
        if (status != 0) success = false;
    }

    BCryptCloseAlgorithmProvider(hAlg, 0);
    return success;
}

bool CryptoUtils::EncryptData(const std::vector<BYTE>& key, const std::vector<BYTE>& iv,
    const std::vector<BYTE>& data, std::vector<BYTE>& encrypted) {
    HCRYPTPROV hProv = 0;
    HCRYPTKEY hKey = 0;

    if (!CryptAcquireContext(&hProv, NULL, MS_ENH_RSA_AES_PROV, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        wprintf(SKW(L"[Crypto] CryptAcquireContext failed: %lu\n"),(unsigned long)GetLastError());

        return false;
    }

    bool success = false;

    struct KEY_BLOB {
        BLOBHEADER header;
        DWORD keySize;
        BYTE key[32]; // 256-bit key
    } keyBlob;

    ZeroMemory(&keyBlob, sizeof(keyBlob));
    keyBlob.header.bType = PLAINTEXTKEYBLOB;
    keyBlob.header.bVersion = CUR_BLOB_VERSION;
    keyBlob.header.aiKeyAlg = CALG_AES_256;
    keyBlob.keySize = (DWORD)key.size();
    memcpy(keyBlob.key, key.data(), key.size());

    if (CryptImportKey(hProv, (BYTE*)&keyBlob, sizeof(BLOBHEADER) + sizeof(DWORD) + key.size(), 0, 0, &hKey)) {

        DWORD mode = CRYPT_MODE_CBC;
        CryptSetKeyParam(hKey, KP_MODE, (BYTE*)&mode, 0);
        CryptSetKeyParam(hKey, KP_IV, iv.data(), 0);

        DWORD dataLen = (DWORD)data.size();
        encrypted.resize(dataLen + 16);

        memcpy(encrypted.data(), data.data(), dataLen);

        if (CryptEncrypt(hKey, 0, TRUE, 0, encrypted.data(), &dataLen, (DWORD)encrypted.size())) {
            encrypted.resize(dataLen);
            success = true;
        }
        else {
            wprintf(SKW(L"[Crypto] CryptEncrypt failed: %lu\n"), (unsigned long)GetLastError());

        }

        CryptDestroyKey(hKey);
    }
    else {
        wprintf(SKW(L"[Crypto] CryptImportKey failed: %lu\n"),(unsigned long)GetLastError());

    }

    CryptReleaseContext(hProv, 0);
    return success;
}

bool CryptoUtils::DecryptData(const std::vector<BYTE>& key, const std::vector<BYTE>& iv,
    const std::vector<BYTE>& encrypted, std::vector<BYTE>& decrypted) {
    HCRYPTPROV hProv = 0;
    HCRYPTKEY hKey = 0;

    if (!CryptAcquireContext(&hProv, NULL, MS_ENH_RSA_AES_PROV, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        std::cerr << "[Crypto] CryptAcquireContext failed: " << GetLastError() << std::endl;
        return false;
    }

    bool success = false;

    struct KEY_BLOB {
        BLOBHEADER header;
        DWORD keySize;
        BYTE key[32];
    } keyBlob;

    ZeroMemory(&keyBlob, sizeof(keyBlob));
    keyBlob.header.bType = PLAINTEXTKEYBLOB;
    keyBlob.header.bVersion = CUR_BLOB_VERSION;
    keyBlob.header.aiKeyAlg = CALG_AES_256;
    keyBlob.keySize = (DWORD)key.size();
    memcpy(keyBlob.key, key.data(), key.size());

    if (CryptImportKey(hProv, (BYTE*)&keyBlob, sizeof(BLOBHEADER) + sizeof(DWORD) + key.size(), 0, 0, &hKey)) {

        DWORD mode = CRYPT_MODE_CBC;
        CryptSetKeyParam(hKey, KP_MODE, (BYTE*)&mode, 0);
        CryptSetKeyParam(hKey, KP_IV, iv.data(), 0);

        DWORD dataLen = (DWORD)encrypted.size();
        decrypted.resize(dataLen);

        memcpy(decrypted.data(), encrypted.data(), dataLen);

        if (CryptDecrypt(hKey, 0, TRUE, 0, decrypted.data(), &dataLen)) {
            decrypted.resize(dataLen);
            success = true;
        }
        else {
            wprintf(SKW(L"[Crypto] CryptDecrypt failed: %lu\n"),(unsigned long)GetLastError());

        }

        CryptDestroyKey(hKey);
    }
    else {
        wprintf(SKW(L"[Crypto] CryptImportKey failed: %lu\n"),(unsigned long)GetLastError());
    }

    CryptReleaseContext(hProv, 0);
    return success;
}

bool CryptoUtils::GenerateHMAC(const std::vector<BYTE>& key,
    const std::vector<BYTE>& data,
    std::vector<BYTE>& hmac) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    NTSTATUS status = 0;

    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status != 0) {
        wprintf(SKW(L"[Crypto] BCryptOpenAlgorithmProvider failed: 0x%08X\n"),(unsigned int)status);
        return false;
    }

    status = BCryptCreateHash(hAlg, &hHash, NULL, 0,
        reinterpret_cast<PUCHAR>(const_cast<BYTE*>(key.data())),
        (ULONG)key.size(), 0);
    if (status != 0) {
        wprintf(SKW(L"[Crypto] BCryptCreateHash failed: 0x%08X\n"),(unsigned int)status);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    status = BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<BYTE*>(data.data())),
        (ULONG)data.size(), 0);
    if (status != 0) {
        wprintf(SKW(L"[Crypto] BCryptHashData failed: 0x%08X\n"),(unsigned int)status);
        BCryptDestroyHash(hHash);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    DWORD hashSize = 0;
    DWORD resultSize = 0;
    status = BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH,
        reinterpret_cast<PUCHAR>(&hashSize),
        sizeof(hashSize), &resultSize, 0);
    if (status != 0) {
        wprintf(SKW(L"[Crypto] BCryptGetProperty failed: 0x%08X\n"),(unsigned int)status);
        BCryptDestroyHash(hHash);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    hmac.resize(hashSize);
    status = BCryptFinishHash(hHash, hmac.data(), (ULONG)hmac.size(), 0);

    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (status != 0) {
        wprintf(SKW(L"[Crypto] BCryptFinishHash failed: 0x%08X\n"),(unsigned int)status);
        return false;
    }

    return true;
}

bool CryptoUtils::VerifyHMAC(const std::vector<BYTE>& key, const std::vector<BYTE>& data,
    const std::vector<BYTE>& hmac) {
    std::vector<BYTE> computedHmac;
    if (!GenerateHMAC(key, data, computedHmac)) {
        return false;
    }

    if (computedHmac.size() != hmac.size()) {
        wprintf(SKW(L"[Crypto] HMAC size mismatch: %zu vs %zu\n"),computedHmac.size(),hmac.size());
        return false;
    }

    BYTE result = 0;
    for (size_t i = 0; i < computedHmac.size(); ++i) {
        result |= computedHmac[i] ^ hmac[i];
    }

    return result == 0;
}

bool CryptoUtils::EncryptAndSign(const std::vector<BYTE>& encryptionKey,
    const std::vector<BYTE>& hmacKey,
    const std::vector<BYTE>& iv,
    const std::vector<BYTE>& data,
    std::vector<BYTE>& output) {

    std::vector<BYTE> encrypted;
    if (!EncryptData(encryptionKey, iv, data, encrypted)) {
        wprintf(SKW(L"[Crypto] EncryptData failed\n"));
        return false;
    }


    std::vector<BYTE> hmac;
    if (!GenerateHMAC(hmacKey, encrypted, hmac)) {
        wprintf(SKW(L"[Crypto] GenerateHMAC failed\n"));
        return false;
    }

    output.resize(hmac.size() + encrypted.size());
    memcpy(output.data(), hmac.data(), hmac.size());
    memcpy(output.data() + hmac.size(), encrypted.data(), encrypted.size());

    return true;
}

bool CryptoUtils::DecryptAndVerify(const std::vector<BYTE>& encryptionKey,
    const std::vector<BYTE>& hmacKey,
    const std::vector<BYTE>& iv,
    const std::vector<BYTE>& encryptedData,
    std::vector<BYTE>& output) {
    if (encryptedData.size() < 32) {
        wprintf(SKW(L"[Crypto] Data too small for HMAC\n"));
        return false;
    }

    size_t hmacSize = 32;
    std::vector<BYTE> receivedHmac(hmacSize);
    std::vector<BYTE> encrypted(encryptedData.size() - hmacSize);

    memcpy(receivedHmac.data(), encryptedData.data(), hmacSize);
    memcpy(encrypted.data(), encryptedData.data() + hmacSize, encrypted.size());

    if (!VerifyHMAC(hmacKey, encrypted, receivedHmac)) {
        wprintf(SKW(L"[Crypto] HMAC verification failed\n"));
        return false;
    }

    if (!DecryptData(encryptionKey, iv, encrypted, output)) {
        wprintf(SKW(L"[Crypto] DecryptData failed\n"));
        return false;
    }

    return true;
}

bool CryptoUtils::GenerateRandomBytes(size_t size, std::vector<BYTE>& output) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_RNG_ALGORITHM, NULL, 0);
    if (status != 0) {
        return false;
    }

    output.resize(size);
    status = BCryptGenRandom(hAlg, output.data(), (ULONG)size, 0);

    BCryptCloseAlgorithmProvider(hAlg, 0);
    return status == 0;
}