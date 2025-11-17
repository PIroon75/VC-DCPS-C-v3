// crypto_core.h
#ifndef CRYPTO_CORE_H
#define CRYPTO_CORE_H

// ===== โครงสร้างกุญแจ LWE แบบง่าย =====

// PublicKey: เก็บ a และ b = a*s + e (mod Q)
typedef struct {
    int a;
    int b;
} PublicKey;

// SecretKey: เก็บ s ค่าเดียว
typedef struct {
    int s;
} SecretKey;

// Ciphertext: (c1, c2) + เก็บ bit จริงสำหรับ simulation
typedef struct {
    int c1;
    int c2;
    int m_bit;   // *** เก็บ plaintext bit ไว้สำหรับ fog aggregate / debug เท่านั้น ***
    int sig;     // signature (mock)
} Ciphertext;

// ฟังก์ชันพื้นฐาน
void setup();
void keygen(PublicKey *pk, SecretKey *sk);
Ciphertext enc(const PublicKey *pk, int bit);
int dec(const SecretKey *sk, Ciphertext ct);

// ฟังก์ชันเพิ่มเติมให้ชื่อเหมือนใน paper
void idgen(const char *user_name, char *out_id, int out_size);
void rekeygen(const SecretKey *sk_from, const PublicKey *pk_to, int *re_key);
int  reenc(int ciphertext, int re_key);

// ฟังก์ชัน Signature แบบ mock
void sign_data(Ciphertext *ct, int sk_sign);
int  verify_signature(const Ciphertext *ct, int pk_sign);

#endif
