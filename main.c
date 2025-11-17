// main.c
#include <stdio.h>
#include "params.h"
#include "entities.h"
#include "crypto_core.h"
#include "blockchain.h"
#include "timer.h"      
 #include "io_crypto.h"


// ตัวแปร global ไว้ใช้แชร์ข้ามเฟส (ง่ายสำหรับเดโม)
SmartMeter sms[NUM_METERS];
FogNode fog;
ControlCenter cc;
Chain chain;
// ... ตัวแปร global เดิม ...
double T_setup_ms = 0, T_reg_ms = 0, T_key_ms = 0;
double T_sim_ms = 0, T_share_ms = 0, T_post_ms = 0, T_query_ms = 0;

// จับเวลาในแต่ละ slot (Phase 4,5)
double slot_phase4_ms[NUM_TIMESLOTS];
double slot_phase5_ms[NUM_TIMESLOTS];

// ===== Phase 1: System Setup =====
void phase_system_setup() {
    printf("\n=== Phase 1: System Setup ===\n");
    setup();
}

// ===== Phase 2: Registration (IDGen) =====
void phase_registration() {
    printf("\n=== Phase 2: Registration (IDGen) ===\n");

    char id_buf[32];
    for (int i = 0; i < NUM_METERS; i++) {
        char name[16];
        // ตั้งชื่อมิเตอร์แบบง่าย ๆ เช่น "SM1", "SM2", ...
        sprintf(name, "SM%d", i + 1);
        idgen(name, id_buf, sizeof(id_buf));
        // ในงานจริง id นี้จะไปผูกกับ blockchain address
    }
}

// ===== Phase 3: Key Generation =====
void phase_key_generation() {
    printf("\n=== Phase 3: Key Generation ===\n");

    // Key ของ Control Center
    PublicKey pk_cc;
    SecretKey sk_cc;
    keygen(&pk_cc, &sk_cc);
    cc_init(&cc, &pk_cc, &sk_cc);

    // Key ของ Smart Meter แต่ละตัว
    for (int i = 0; i < NUM_METERS; i++) {
        PublicKey pk_sm;
        SecretKey sk_sm;
        keygen(&pk_sm, &sk_sm);
        sm_init(&sms[i], i + 1, &pk_sm, &sk_sm);
    }
}



// ===== Phase 4: Data Collection & Aggregation =====
int phase_data_collection_and_aggregation() {
    printf("\n=== Phase 4: Data Collection & Aggregation ===\n");

    fog_init(&fog);

    for (int i = 0; i < NUM_METERS; i++) {
    double value = sm_measure_energy(&sms[i]);
    Ciphertext ct = sm_encrypt_reading(&sms[i], value, THRESHOLD_KWH);
    fog_receive(&fog, ct, &sms[i]);
}

int high_count = fog_aggregate(&fog);
return high_count;

}

// ===== Phase 5: Data Reading =====
void phase_data_reading(int high_count) {
    printf("\n=== Phase 5: Data Reading ===\n");
    if (high_count != -1) {
        cc_decrypt_agg(&cc, high_count);
    } else {
        printf("[CC] No data to read.\n");
    }
}

// ===== Phase 4–5 (Multi-round Simulation) =====
void phase_simulation() {
    printf("\n=== Phase 4-5: Multi-round Simulation over %d time slots ===\n", NUM_TIMESLOTS);

    int total_high = 0;

    for (int t = 0; t < NUM_TIMESLOTS; t++) {
        printf("\n--- Time slot %d ---\n", t + 1);

        chain_new_block(&chain);

        // ---- จับเวลา Phase 4 ----
        Timer tt4; timer_start(&tt4);
        int high_count = phase_data_collection_and_aggregation();
        slot_phase4_ms[t] = timer_stop_ms(&tt4);

        // log ลง blockchain (FOG_AGG)
        Transaction tx1 = {0};
        tx1.slot   = t + 1;
        tx1.sm_id  = -1;
        tx1.type   = TX_FOG_AGG;
        tx1.value1 = high_count;
        tx1.value2 = NUM_METERS;
        chain_add_tx(&chain, tx1);

        // ---- จับเวลา Phase 5 ----
        Timer tt5; timer_start(&tt5);
        phase_data_reading(high_count);
        slot_phase5_ms[t] = timer_stop_ms(&tt5);

        // log ลง blockchain (CC_READ)
        Transaction tx2 = {0};
        tx2.slot   = t + 1;
        tx2.sm_id  = -1;
        tx2.type   = TX_CC_READ;
        tx2.value1 = high_count;
        tx2.value2 = 0;
        chain_add_tx(&chain, tx2);

        if (high_count > 0) total_high += high_count;

        // แสดงเวลาต่อ slot แบบอ่านง่าย
        printf("[Timing] Slot %d: Phase4=%.3f ms, Phase5=%.3f ms\n",
               t+1, slot_phase4_ms[t], slot_phase5_ms[t]);
    }

    double avg_high = (double) total_high / NUM_TIMESLOTS;
    printf("\n[Summary] Total high-load meters over all slots = %d\n", total_high);
    printf("[Summary] Average high-load meters per slot   = %.2f\n", avg_high);
}



// ===== Phase 6: Data Sharing (ReKeyGen + ReEnc, mock) =====
void phase_data_sharing() {
    printf("\n=== Phase 6: Data Sharing (Proxy Re-Encryption, mock) ===\n");

    PublicKey pk_tu;
    SecretKey sk_tu;
    keygen(&pk_tu, &sk_tu);

    int re_key;
    rekeygen(&cc.sk, &pk_tu, &re_key);

    int example_high_count = 2;     // ตัวอย่างค่าที่จะแชร์
    int c2 = reenc(example_high_count, re_key);

    printf("[TU] (mock) would decrypt re-encrypted value c'=%d\n", c2);

    // == เพิ่มธุรกรรม DATA_SHARE ลงเชน ==
    Transaction tx = {0};
    tx.slot   = -1;                 // ไม่ผูก slot ใดเป็นพิเศษ
    tx.sm_id  = -1;
    tx.type   = TX_DATA_SHARE;
    tx.value1 = c2;                 // ค่า re-encrypted
    tx.value2 = 0;
    chain_add_tx(&chain, tx);
}

// คืนค่า high_load_meters ของ slot ที่ระบุ จาก tx type=TX_FOG_AGG ใน blockchain
// ถ้าไม่เจอ ให้คืน -1
int get_high_for_slot_from_chain(int slot) {
    for (int bi = 0; bi < chain.block_count; bi++) {
        Block *b = &chain.blocks[bi];
        for (int ti = 0; ti < b->tx_count; ti++) {
            Transaction *tx = &b->txs[ti];
            if (tx->slot == slot && tx->type == TX_FOG_AGG) {
                return tx->value1; // v1 = high_load_meters
            }
        }
    }
    return -1;
}


// ===== Phase 7: Post-Validation & Payment (mock on blockchain) =====
void phase_post_validation_payment() {
    printf("\n=== Phase 7: Post-Validation and Payment (mock) ===\n");

    int valid_slots = 0;
    int total_high  = 0;

    // วนตรวจทุก time slot ที่เราจำลอง
    for (int t = 1; t <= NUM_TIMESLOTS; t++) {
        int fog_ok = 0;
        int cc_ok  = 0;
        int high_for_slot = 0;

        // เดินดูทุก block / tx ใน chain
        for (int bi = 0; bi < chain.block_count; bi++) {
            Block *b = &chain.blocks[bi];
            for (int ti = 0; ti < b->tx_count; ti++) {
                Transaction *tx = &b->txs[ti];
                if (tx->slot != t) continue;

                if (tx->type == TX_FOG_AGG) {
                    fog_ok = 1;
                    high_for_slot = tx->value1; // high_load_meters ใน slot นี้
                } else if (tx->type == TX_CC_READ) {
                    cc_ok = 1;
                }
            }
        }

        if (fog_ok && cc_ok) {
            valid_slots++;
            total_high += high_for_slot;
            printf("[PV] slot %d: OK (high_load=%d)\n", t, high_for_slot);
        } else {
            printf("[PV] slot %d: INVALID (fog_ok=%d, cc_ok=%d)\n",
                   t, fog_ok, cc_ok);
        }
    }

    // คิด reward แบบง่าย ๆ: 10 token ต่อ 1 valid slot
    int reward = valid_slots * 10;

    printf("[PV] valid slots = %d / %d\n", valid_slots, NUM_TIMESLOTS);
    printf("[PV] total high-load (sum over valid slots) = %d\n", total_high);
    printf("[Payment] reward tokens for CC = %d\n", reward);

    // เพิ่มธุรกรรม POST_VALID ลง blockchain
    Transaction tx = {0};
    tx.slot   = 0;            // 0 = result summary ไม่อิง slot เฉพาะ
    tx.sm_id  = -1;
    tx.type   = TX_POST_VALID;
    tx.value1 = valid_slots;  // จำนวน valid slots
    tx.value2 = reward;       // จำนวน tokens
    tx.sig    = 0;            // ยังไม่ใช้ลายเซ็นบน tx

    chain_add_tx(&chain, tx);
}

// ===== Phase 8: Advanced Query (range query บน high-load meters) =====
void phase_advanced_query() {
    printf("\n=== Phase 8: Advanced Query (range over high-load meters) ===\n");

    // Query 1: หา slot ที่มี high_load อยู่ในช่วง [min_range, max_range]
    int min_range = 2;               // ปรับได้ตามที่อยากลอง
    int max_range = NUM_METERS;      // สูงสุดคือจำนวนมิเตอร์ทั้งหมด

    printf("[Q1] Slots with high-load meters between %d and %d:\n",
           min_range, max_range);

    int count_slots = 0;
    for (int t = 1; t <= NUM_TIMESLOTS; t++) {
        int high = get_high_for_slot_from_chain(t);
        if (high >= min_range && high <= max_range) {
            printf("     - slot %d: high_load=%d\n", t, high);
            count_slots++;
        }
    }
    if (count_slots == 0) {
        printf("     (no slots in this range)\n");
    }

    // Query 2: หา slot ที่มี high_load มากที่สุด
    int best_slot = -1;
    int best_val  = -1;
    for (int t = 1; t <= NUM_TIMESLOTS; t++) {
        int high = get_high_for_slot_from_chain(t);
        if (high >= 0 && high > best_val) {
            best_val  = high;
            best_slot = t;
        }
    }

    if (best_slot >= 0) {
        printf("[Q2] Slot with MAX high-load meters: slot %d (high_load=%d)\n",
               best_slot, best_val);
    } else {
        printf("[Q2] No data to compute max high-load.\n");
    }
}




// ===== main() =====
int main() {
    printf("=== VC-DCPS C Simplified Demo ===\n");

    Timer tt;

    timer_start(&tt);
    phase_system_setup();
    T_setup_ms = timer_stop_ms(&tt);

    chain_init(&chain);

    timer_start(&tt);
    phase_registration();
    T_reg_ms = timer_stop_ms(&tt);

    timer_start(&tt);
    phase_key_generation();
    T_key_ms = timer_stop_ms(&tt);
    /* ===== Phase 3.5: I/O Encrypt/Decrypt (batch) ===== */
printf("\n=== Phase 3.5: I/O Encrypt/Decrypt (batch) ===\n");

// เข้ารหัสไฟล์ทั้งหมดในโฟลเดอร์ logs/ -> encrypted/
timer_start(&tt);
encrypt_logs_dir("logs", NULL, &sms[0].pk);   // หรือ &cc.pk ถ้าคีย์ศูนย์กลางอยู่ที่ CC
double T_enc_batch = timer_stop_ms(&tt);

// ถอดรหัสไฟล์ทั้งหมดในโฟลเดอร์ encrypted/ -> decrypted/
timer_start(&tt);
decrypt_ct_dir("encrypted", NULL, &sms[0].sk); // หรือ &cc.sk
double T_dec_batch = timer_stop_ms(&tt);

printf("[I/O] encrypt batch = %.3f ms, decrypt batch = %.3f ms\n",
       T_enc_batch, T_dec_batch);

    timer_start(&tt);
    phase_simulation();              // <- เดี๋ยวเราไปจับ per-slot ข้างในด้วย
    T_sim_ms = timer_stop_ms(&tt);

    timer_start(&tt);
    phase_simulation();              // <- เดี๋ยวเราไปจับ per-slot ข้างในด้วย
    T_sim_ms = timer_stop_ms(&tt);

    timer_start(&tt);
    phase_data_sharing();
    T_share_ms = timer_stop_ms(&tt);

    timer_start(&tt);
    phase_post_validation_payment();
    T_post_ms = timer_stop_ms(&tt);

    timer_start(&tt);
    phase_advanced_query();
    T_query_ms = timer_stop_ms(&tt);

    chain_print(&chain);

    // ---- สรุปเวลารวมแต่ละ Phase ----
    printf("\n=== Timing Summary (ms) ===\n");
    printf("Phase 1  Setup:                 %.3f ms\n", T_setup_ms);
    printf("Phase 2  Registration (IDGen):  %.3f ms\n", T_reg_ms);
    printf("Phase 3  KeyGen:                %.3f ms\n", T_key_ms);
    printf("Phase 4-5 Simulation (total):   %.3f ms\n", T_sim_ms);
    printf("Phase 6  Data Sharing:          %.3f ms\n", T_share_ms);
    printf("Phase 7  Post-Validation:       %.3f ms\n", T_post_ms);
    printf("Phase 8  Advanced Query:        %.3f ms\n", T_query_ms);

    // ---- รายงาน per-slot ----
    double sum4=0, sum5=0;
    for (int t=0; t<NUM_TIMESLOTS; t++) { sum4 += slot_phase4_ms[t]; sum5 += slot_phase5_ms[t]; }
    printf("\nPhase 4 per-slot avg: %.3f ms  (min/max: ", (sum4/NUM_TIMESLOTS));
    double mn4=1e18, mx4=0, mn5=1e18, mx5=0;
    for (int t=0; t<NUM_TIMESLOTS; t++) { if (slot_phase4_ms[t]<mn4) mn4=slot_phase4_ms[t]; if (slot_phase4_ms[t]>mx4) mx4=slot_phase4_ms[t]; }
    printf("%.3f / %.3f)\n", mn4, mx4);

    printf("Phase 5 per-slot avg: %.3f ms  (min/max: ", (sum5/NUM_TIMESLOTS));
    for (int t=0; t<NUM_TIMESLOTS; t++) { if (slot_phase5_ms[t]<mn5) mn5=slot_phase5_ms[t]; if (slot_phase5_ms[t]>mx5) mx5=slot_phase5_ms[t]; }
    printf("%.3f / %.3f)\n", mn5, mx5);

    return 0;
}


