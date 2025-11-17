// io_crypto.h
#ifndef IO_CRYPTO_H
#define IO_CRYPTO_H

#include "crypto_core.h"   // มี typedef ของ PublicKey/SecretKey/Ciphertext

// เข้ารหัสไฟล์ .csv ทั้งโฟลเดอร์ in_dir -> สร้างไฟล์ .enc.csv ในโฟลเดอร์ "encrypted"
int encrypt_logs_dir(const char *in_dir, const char *out_dir_ignored, const PublicKey *pk);

// ถอดรหัสไฟล์ .enc.csv ทั้งโฟลเดอร์ in_dir -> สร้างไฟล์ .dec.csv ในโฟลเดอร์ "decrypted"
int decrypt_ct_dir  (const char *in_dir, const char *out_dir_ignored, const SecretKey *sk);

#endif // IO_CRYPTO_H
