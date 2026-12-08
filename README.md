# 🔐 RAES-256: Riemann-AES Hybrid Encryption Library
***DİSCLAİMER*** Bu Proje Yalnız Eğitimsel/Deneysel amaçlıdır.Gerçek Sistemlerde Kullanılamaz!


[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Language: C99](https://img.shields.io/badge/Language-C99-blue.svg)](https://en.wikipedia.org/wiki/C99)
[![Language: Python 3](https://img.shields.io/badge/Language-Python_3-green.svg)](https://www.python.org/)
[![Security: AES-256-GCM](https://img.shields.io/badge/Security-AES--256--GCM-red.svg)](https://en.wikipedia.org/wiki/Galois/Counter_Mode)

**RAES-256** (Riemann-AES Hybrid Engine) — riyazi yaradıcılıq və sənaye standartlarını birləşdirən yüksək performanslı kriptoqrafik kitabxanadır. Bu layihə **Riemann Zeta funksiyasının** kritik simmetriya xassələrindən istifadə edərək unikal entropiya yaradır və onu **AES-256-GCM** ilə birləşdirərək maksimum təhlükəsizlik təmin edir.

Layihə **C99** dilində yazılmış yüksək sürətli nüvəyə və rahat istifadə üçün **Python 3** wrapper-ına malikdir.

---

## 🌟 Əsas Xüsusiyyətlər

*   **Unikal Entropiya Mühərriki:** Riemann Zeta funksiyasının ilk qeyri-trivial sıfırları və kvadrat diskriminant düsturları əsasında yaradılmış xüsusi entropiya genişləndirici.
*   **🛡️ Sənaye Standartı Şifrələmə:** NIST tərəfindən təsdiqlənmiş **AES-256-GCM** (Galois/Counter Mode) alqoritmi.
*   **🔑 Güclü Açar Törətmə (KDF):** Açarlar birbaşa toxumdan deyil, **HKDF-SHA256** (HMAC-based Key Derivation Function) vasitəsilə törədilir. Riemann çıxışı burada "Salt" kimi istifadə olunur.
*   **🐍 Python İnteqrasiyası:** `ctypes` vasitəsilə tam inteqrasiya olunmuş Python modulu. Sadə API ilə şifrələmə/deşifrələmə.
*   **⚡ Yüksək Performans:** SIMD instrukciyaları (AVX/SSE) və optimallaşdırılmış C kodu.
*   **🧹 Yaddaş Təhlükəsizliyi:** Həssas verilənlər (açarlar, plaintext) istifadədən sonra `OPENSSL_cleanse` ilə yaddaşdan silinir.
*   **✅ Autentifikasiya:** GCM rejimi sayəsində hər mesajın bütövlüyü (Integrity) və həqiqiliyi (Authenticity) avtomatik yoxlanılır.

-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
## 🏗️ Arxitektura

RAES-256 hibrid model üzərində qurulub:

1.  **Toxum (Seed):** Sistemdən (`/dev/urandom`) və ya istifadəçidən alınan 64-bitlik təsadüfi ədəd.
2.  **Riemann Genişləndirməsi:** Toxum Riemann sabitləri və riyazi düsturlarla işlənərək unikal 64 baytlıq "Salt" yaradır.
    *   *Düstur:* $Disc = |b^2 - 4ac|$ (burada $a, b, c$ Riemann simmetriyası ilə törədilir).
3.  **HKDF-SHA256:** `Seed` + `Riemann Salt` -> **HKDF** -> 256-bitlik AES Açıarı.
4.  **Şifrələmə:** Mesaj **AES-256-GCM** ilə şifrələnir və 16 baytlıq `Tag` (Autentifikasiya etiketi) yaradılır.

```mermaid
graph LR
    A[Seed /dev/urandom] --> B(Riemann Expander);
    B --> C{Salt};
    A --> D[HKDF-SHA256];
    C --> D;
    D --> E[AES-256 Key];
    F[Plaintext] --> G[AES-256-GCM];
    E --> G;
    G --> H[Ciphertext + Tag];
```
## 🚀 Quraşdırma və İstifadə

### Tələblər
**GCC Compiler (v9.0+)**
***OpenSSL Development Libraries (`libssl-dev`)***
***Python 3.x***
***Make utility***

### 1. Kitabxananı Yığmaq (Build)

Layihə qovluğuna daxil olun və `make` əmrini icra edin:

```bash
git clone https://github.com/USERNAME/RAES-256.git
cd RAES-256
make
```
Bu əmr "libraes.so" (dinamik kitabxana) və "test_app" (nümunə proqram) yaradacaq.

> **Qeyd:** Əgər `libraes.so` tapılmadı xətası alırsınızsa, aşağıdakı əmri işlədin:
> ```bash
> export LD_LIBRARY_PATH=.:$LD_LIBRARY_PATH
> ```

### 2. C Dilində İstifadə

`main.c` faylında nümunə var. Sadəcə `raes_lib.h` başlıq faylını daxil edin:

```c
#include "raes_lib.h"
#include <stdio.h>

int main() {
    uint8_t key[32], iv[12], tag[16];
    uint8_t ciphertext[100], plaintext[100];
    
    // 1. Açar yarat (Riemann + HKDF)
    raes_generate_key(123456789, key);
    
    // 2. Şifrələ
    const char *msg = "Salam Dünya!";
    int len = raes_encrypt((uint8_t*)msg, 12, key, iv, ciphertext, tag);
    
    // 3. Deşifrələ
    int dec_len = raes_decrypt(ciphertext, len, key, iv, tag, plaintext);
    
    printf("Mesaj: %s\n", plaintext);
    return 0;
}
```

Kompilyasiya:
```bash
gcc main.c -L. -lraes -lcrypto -lm -o app
./app
```

### 3. Python Dilində İstifadə

Python skriptinizdə `raes_python.py` modulunu idxal edin:

```python
from raes_python import RAESCipher

# Obekt yarat (toxum ilə və ya avtomatik)
cipher = RAESCipher(seed=999999)

message = "Bu mesaj Riemann simmetriyası ilə qorunur."

# Şifrələ
ct, iv, tag = cipher.encrypt(message)
print(f"Şifrəli: {ct.hex()}")

# Deşifrələ
try:
    original = cipher.decrypt(ct, iv, tag)
    print(f"Açıldı: {original}")
except Exception as e:
    print(f"Xəta: {e}")
```

İşə salma:
```bash
python3 raes_python.py
```

---

## 🧪 Test Nəticələri

Layihə aşağıdakı testlərdən uğurla keçib:

| Test | Nəticə | Təsvir |
| :--- | :---: | :--- |
| **Avalanche Effect** | ✅ Keçdi | 1 bit dəyişiklik ~50% çıxış dəyişikliyi yaradır. |
| **Bit Distribution** | ✅ Keçdi | Chi-square testi təsadüfi paylanmanı təsdiqləyir. |
| **Timing Attack** | ✅ Keçdi | Constant-time əməliyyatlar təmin edilir. |
| **Integrity Check** | ✅ Keçdi | Tag dəyişdirildikdə deşifrələmə uğursuz olur. |
| **Cross-Language** | ✅ Keçdi | C və Python arasında mükəmməl uyğunluq. |

---

## ️ Təhlükəsizlik Qeydləri

*   Bu layihə **təhsil, tədqiqat və eksperimental** məqsədlər üçün nəzərdə tutulub.
*   **Riemann Mühərriki:** Riemann hissəsi entropiya mənbəyi kimi istifadə olunur, lakin əsas təhlükəsizlik **HKDF** və **AES-256-GCM** standartlarına əsaslanır.
*   Real prodakşn (bank, hərbi, tibbi) mühitlərində istifadə etməzdən əvvəl əlavə peşəkar kriptoqrafik audit tövsiyə olunur.
*   Heç vaxt eyni `Key` + `IV` cütünü iki dəfə istifadə etməyin (GCM rejimi üçün vacibdir).

---

## 📜 Lisenziya

Bu layihə **MIT License** altında yayımlanır. İstənilən şəxs bu kodu istifadə edə, dəyişdirə və paylaşa bilər.

---
[Bu layihəni GitHub-da ulduzlayın ⭐](https://github.com/imancrypt/RAES)
---
*Made with ❤️ and Mathematics.*
```
