// io_crypto.c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <errno.h>

#ifdef _WIN32
  #include <direct.h>
  #define MKDIR(p) _mkdir(p)
  #define PATHSEP '\\'
  #include <windows.h>
#else
  #include <unistd.h>
  #include <dirent.h>
  #include <strings.h>   // strcasecmp
  #define MKDIR(p) mkdir((p), 0755)
  #define PATHSEP '/'
#endif

#include "io_crypto.h"
#include "crypto_core.h"
#include "timer.h"

static FILE *g_csv_enc = NULL;
static FILE *g_csv_dec = NULL;

// ---------- utils ----------
static void ensure_dir(const char *dir) {
  if (MKDIR(dir) != 0) {
    // ปล่อยผ่านถ้ามีอยู่แล้ว
  }
}

// iterate .csv files and call fn(dir, fullpath, pk, sk, counter)
#ifdef _WIN32
static int iterate_csv(const char *dir,
  void (*fn)(const char*, const char*, const PublicKey*, const SecretKey*, int*),
  const PublicKey *pk, const SecretKey *sk, int *counter)
{
  char pattern[MAX_PATH];
  snprintf(pattern, sizeof(pattern), "%s%c*.csv", dir, PATHSEP);

  WIN32_FIND_DATAA fd;
  HANDLE h = FindFirstFileA(pattern, &fd);
  if (h == INVALID_HANDLE_VALUE) return 0;

  do {
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
    char fullpath[MAX_PATH];
    snprintf(fullpath, sizeof(fullpath), "%s%c%s", dir, PATHSEP, fd.cFileName);
    fn(dir, fullpath, pk, sk, counter);
  } while (FindNextFileA(h, &fd));
  FindClose(h);
  return 0;
}
#else
static int iterate_csv(const char *dir,
  void (*fn)(const char*, const char*, const PublicKey*, const SecretKey*, int*),
  const PublicKey *pk, const SecretKey *sk, int *counter)
{
  DIR *d = opendir(dir);
  if (!d) return -1;
  struct dirent *ent;
  while ((ent = readdir(d))) {
    if (ent->d_name[0] == '.') continue;
    const char *name = ent->d_name;
    size_t L = strlen(name);
    if (L < 4 || strcasecmp(name + (L-4), ".csv") != 0) continue;
    char full[1024];
    snprintf(full, sizeof(full), "%s%c%s", dir, PATHSEP, name);
    fn(dir, full, pk, sk, counter);
  }
  closedir(d);
  return 0;
}
#endif

// ---------- encrypt one file ----------
static void encrypt_one_file(const char *in_dir, const char *infile,
  const PublicKey *pk, const SecretKey *sk_unused, int *counter)
{
  (void)in_dir; (void)sk_unused;

  Timer t_all;  timer_start(&t_all);
  double enc_ms_acc = 0.0;
  int rows = 0;

  ensure_dir("encrypted");

  const char *base = strrchr(infile, PATHSEP);
  base = base ? base+1 : infile;

  char outfile[1024];
  snprintf(outfile, sizeof(outfile), "encrypted%c%s.enc.csv", PATHSEP, base);

  FILE *fin = fopen(infile, "r");
  if (!fin) { fprintf(stderr, "[encrypt] open input fail: %s\n", infile); return; }
  FILE *fout = fopen(outfile, "w");
  if (!fout){ fprintf(stderr, "[encrypt] open output fail: %s\n", outfile); fclose(fin); return; }

  fprintf(fout, "slot,meter_id,c1,c2\n");

  char line[2048];
  if (fgets(line, sizeof(line), fin)) { /* skip header */ }

  while (fgets(line, sizeof(line), fin)) {
    int slot=0, meter_id=0, bit=0;
    double val=0.0;
    // ปรับตรงนี้ให้ตรงกับ CSV จริง: slot,meter_id,value_kwh,bit
    if (sscanf(line, "%d,%d,%lf,%d", &slot, &meter_id, &val, &bit) < 4) continue;

    Timer t1; timer_start(&t1);
    Ciphertext ct = enc(pk, bit);
    enc_ms_acc += timer_stop_ms(&t1);

    fprintf(fout, "%d,%d,%d,%d\n", slot, meter_id, ct.c1, ct.c2);
    rows++; if (counter) (*counter)++;
  }

  fclose(fin); fclose(fout);

  double total_ms = timer_stop_ms(&t_all);
  double krows_per_s = (total_ms > 0) ? (rows / total_ms) : 0.0; // rows/ms = krows/s
  printf("[enc/time] file=%s rows=%d total=%.3f ms enc-loop=%.3f ms (%.2f krows/s)\n",
         base, rows, total_ms, enc_ms_acc, krows_per_s);

  if (g_csv_enc) {
    fprintf(g_csv_enc, "%s,%d,%.6f,%.6f\n", base, rows, total_ms, enc_ms_acc);
    fflush(g_csv_enc);
  }
}

// ---------- decrypt one file ----------
static void decrypt_one_file(const char *in_dir, const char *infile,
  const PublicKey *pk_unused, const SecretKey *sk, int *counter)
{
  (void)in_dir; (void)pk_unused;

  Timer t_all;  timer_start(&t_all);
  double dec_ms_acc = 0.0;
  int rows = 0;

  ensure_dir("decrypted");

  const char *base = strrchr(infile, PATHSEP);
  base = base ? base+1 : infile;

  // เปลี่ยนชื่อ .enc.csv -> .dec.csv
  char outfile[1024];
  const char *p = strstr(base, ".enc.csv");
  if (p) {
    int stem = (int)(p - base);
    snprintf(outfile, sizeof(outfile), "decrypted%c%.*s.dec.csv", PATHSEP, stem, base);
  } else {
    snprintf(outfile, sizeof(outfile), "decrypted%c%s.dec.csv", PATHSEP, base);
  }

  FILE *fin = fopen(infile, "r");
  if (!fin) { fprintf(stderr, "[decrypt] open input fail: %s\n", infile); return; }
  FILE *fout = fopen(outfile, "w");
  if (!fout){ fprintf(stderr, "[decrypt] open output fail: %s\n", outfile); fclose(fin); return; }

  char line[2048];
  if (fgets(line, sizeof(line), fin)) { /* skip header */ }
  fprintf(fout, "slot,meter_id,bit\n");

  while (fgets(line, sizeof(line), fin)) {
    int slot=0, meter_id=0, c1=0, c2=0;
    if (sscanf(line, "%d,%d,%d,%d", &slot, &meter_id, &c1, &c2) < 4) continue;

    Ciphertext ct = (Ciphertext){ .c1=c1, .c2=c2 };

    Timer t1; timer_start(&t1);
    int bit = dec(sk, ct);
    dec_ms_acc += timer_stop_ms(&t1);

    fprintf(fout, "%d,%d,%d\n", slot, meter_id, bit);
    rows++; if (counter) (*counter)++;
  }

  fclose(fin); fclose(fout);

  double total_ms = timer_stop_ms(&t_all);
  double krows_per_s = (total_ms > 0) ? (rows / total_ms) : 0.0;
  printf("[dec/time] file=%s rows=%d total=%.3f ms dec-loop=%.3f ms (%.2f krows/s)\n",
         base, rows, total_ms, dec_ms_acc, krows_per_s);

  if (g_csv_dec) {
    fprintf(g_csv_dec, "%s,%d,%.6f,%.6f\n", base, rows, total_ms, dec_ms_acc);
    fflush(g_csv_dec);
  }
}

// ---------- directory-level APIs ----------
int encrypt_logs_dir(const char *in_dir, const char *out_dir_ignored, const PublicKey *pk) {
  (void)out_dir_ignored;
  ensure_dir("encrypted");
  g_csv_enc = fopen("timing_encrypt.csv", "w");
  if (g_csv_enc) fprintf(g_csv_enc, "file,rows,total_ms,enc_ms\n");

  Timer T; timer_start(&T);
  int count = 0;
  iterate_csv(in_dir, encrypt_one_file, pk, NULL, &count);
  double dir_ms = timer_stop_ms(&T);

  if (g_csv_enc) { fclose(g_csv_enc); g_csv_enc = NULL; }

  printf("[enc/dir] input_dir=%s total_rows=%d total_time=%.3f ms\n", in_dir, count, dir_ms);
  return 0;
}

int decrypt_ct_dir(const char *in_dir, const char *out_dir_ignored, const SecretKey *sk) {
  (void)out_dir_ignored;
  ensure_dir("decrypted");
  g_csv_dec = fopen("timing_decrypt.csv", "w");
  if (g_csv_dec) fprintf(g_csv_dec, "file,rows,total_ms,dec_ms\n");

  Timer T; timer_start(&T);
  int count = 0;
  iterate_csv(in_dir, decrypt_one_file, NULL, sk, &count);
  double dir_ms = timer_stop_ms(&T);

  if (g_csv_dec) { fclose(g_csv_dec); g_csv_dec = NULL; }

  printf("[dec/dir] input_dir=%s total_rows=%d total_time=%.3f ms\n", in_dir, count, dir_ms);
  return 0;
}
