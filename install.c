/* March Madness Revived builder for PS5 (ELF payload). Just run it.
 * Finds the mod folder and your BLUS30444 game by itself, writes to "/data/homebrew/Output mod".
 * Never modifies the mod or the game. Verifies every file it writes. Safe to re-run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/stat.h>
#include <dirent.h>

#ifdef __PROSPERO__
typedef struct { char pad[45]; char msg[3075]; } note_t;
int sceKernelSendNotificationRequest(int, note_t *, size_t, int);
#endif
static FILE *logf_;
static void say(int popup, const char *fmt, ...) {
  char m[1024]; va_list a; va_start(a, fmt); vsnprintf(m, sizeof m, fmt, a); va_end(a);
  puts(m); if (logf_) { fprintf(logf_, "%s\n", m); fflush(logf_); }
#ifdef __PROSPERO__
  if (popup) { note_t n; memset(&n, 0, sizeof n); snprintf(n.msg, sizeof n.msg, "MMR: %s", m);
               sceKernelSendNotificationRequest(0, &n, sizeof n, 0); }
#else
  (void)popup;
#endif
}
#define DIE(...) do { say(1, __VA_ARGS__); exit(1); } while (0)
static void *xm(size_t n) { void *p = malloc(n ? n : 1); if (!p) DIE("Out of memory (%zu bytes)", n); return p; }
static char *join(const char *a, const char *b) {
  if (b[0] == '/' || strstr(b, "..") || strchr(b, '\\')) DIE("Unsafe path: %s", b);
  char *p = xm(strlen(a) + strlen(b) + 2); sprintf(p, "%s/%s", a, b); return p;
}

/* ---- SHA-256 ---- */
typedef struct { uint32_t h[8]; uint8_t b[64]; uint64_t n; } sha_t;
static const uint32_t K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define R(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
static void block(sha_t *s, const uint8_t *p) {
  uint32_t w[64], v[8];
  for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i]<<24 | p[4*i+1]<<16 | p[4*i+2]<<8 | p[4*i+3];
  for (int i = 16; i < 64; i++) w[i] = w[i-16] + (R(w[i-15],7)^R(w[i-15],18)^(w[i-15]>>3)) + w[i-7] + (R(w[i-2],17)^R(w[i-2],19)^(w[i-2]>>10));
  memcpy(v, s->h, sizeof v);
  for (int i = 0; i < 64; i++) {
    uint32_t t1 = v[7] + (R(v[4],6)^R(v[4],11)^R(v[4],25)) + ((v[4]&v[5])^(~v[4]&v[6])) + K[i] + w[i];
    uint32_t t2 = (R(v[0],2)^R(v[0],13)^R(v[0],22)) + ((v[0]&v[1])^(v[0]&v[2])^(v[1]&v[2]));
    for (int j = 7; j; j--) v[j] = v[j-1];
    v[4] += t1; v[0] = t1 + t2;
  }
  for (int i = 0; i < 8; i++) s->h[i] += v[i];
}
static void sha_init(sha_t *s) {
  static const uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  memcpy(s->h, h, sizeof h); s->n = 0;
}
static void sha_add(sha_t *s, const void *d, size_t len) {
  const uint8_t *p = d;
  while (len) {
    size_t o = s->n % 64, t = 64 - o; if (t > len) t = len;
    memcpy(s->b + o, p, t); s->n += t; p += t; len -= t;
    if (s->n % 64 == 0) block(s, s->b);
  }
}
static void sha_hex(sha_t *s, char out[65]) {
  uint64_t bits = s->n * 8; uint8_t c = 0x80, len[8];
  sha_add(s, &c, 1); c = 0; while (s->n % 64 != 56) sha_add(s, &c, 1);
  for (int i = 0; i < 8; i++) len[i] = bits >> (56 - 8*i);
  sha_add(s, len, 8);
  for (int i = 0; i < 8; i++) sprintf(out + 8*i, "%08x", s->h[i]);
}

/* ---- files ---- */
static uint8_t io[1 << 20];
static void mkparents(const char *path) {
  char *p = strdup(path);
  for (char *s = p + 1; *s; s++) if (*s == '/') { *s = 0; if (mkdir(p, 0777) && errno != EEXIST) DIE("mkdir failed: %s", p); *s = '/'; }
  free(p);
}
/* hash src, optionally copying to dst. returns size, or -1 if src can't be opened */
static long long stream(const char *src, const char *dst, char hex[65]) {
  FILE *in = fopen(src, "rb"), *out = NULL; if (!in) return -1;
  if (dst) { mkparents(dst); if (!(out = fopen(dst, "wb"))) DIE("Cannot write %s", dst); }
  sha_t s; sha_init(&s); size_t n; long long total = 0;
  while ((n = fread(io, 1, sizeof io, in))) {
    sha_add(&s, io, n); total += n;
    if (out && fwrite(io, 1, n, out) != n) DIE("Write failed (disk full?): %s", dst);
  }
  if (ferror(in)) DIE("Read failed: %s", src);
  fclose(in); if (out && fclose(out)) DIE("Write failed: %s", dst);
  sha_hex(&s, hex); return total;
}
static uint8_t *slurp(const char *path, size_t *len) {
  struct stat st; FILE *f = fopen(path, "rb");
  if (!f || stat(path, &st)) DIE("Missing file: %s", path);
  uint8_t *b = xm(st.st_size + 1);
  if (fread(b, 1, st.st_size, f) != (size_t)st.st_size) DIE("Read failed: %s", path);
  fclose(f); b[st.st_size] = 0; *len = st.st_size; return b;
}

/* ---- tiny JSON (strings, numbers, arrays, objects) ---- */
typedef struct J { char *key, *str; long long num; struct J *child, *next; } J;
static char *p_;
static void ws(void) { while (*p_ && strchr(" \t\r\n,:", *p_)) p_++; }
static char *jstr(void) {
  char *start = ++p_, *w = start;
  while (*p_ && *p_ != '"') { if (*p_ == '\\') p_++; *w++ = *p_++; }
  if (!*p_) DIE("Bad JSON");
  p_++; *w = 0; return start;
}
static J *jval(void) {
  J *j = xm(sizeof *j); memset(j, 0, sizeof *j); ws();
  if (*p_ == '"') j->str = jstr();
  else if (*p_ == '{' || *p_ == '[') {
    int obj = *p_++ == '{'; J **tail = &j->child;
    for (;;) {
      ws(); if (*p_ == '}' || *p_ == ']') { p_++; break; }
      if (!*p_) DIE("Bad JSON");
      char *k = NULL; if (obj) { k = jstr(); ws(); }
      J *c = jval(); c->key = k; *tail = c; tail = &c->next;
    }
  } else { char *e; j->num = strtoll(p_, &e, 10); if (e == p_) DIE("Bad JSON"); p_ = e; }
  return j;
}
static J *jload(const char *path) {
  size_t n; p_ = (char *)slurp(path, &n);
  if (n >= 3 && !memcmp(p_, "\xef\xbb\xbf", 3)) p_ += 3;
  return jval();
}
static J *get(J *o, const char *k) { for (J *c = o->child; c; c = c->next) if (c->key && !strcmp(c->key, k)) return c; DIE("Manifest missing %s", k); }
static J *at(J *a, int i) { J *c = a->child; while (c && i--) c = c->next; if (!c) DIE("Bad manifest entry"); return c; }

/* ---- RefPack + deltas (same logic as mmr_core.py) ---- */
typedef struct { uint8_t *d; size_t n; } buf_t;
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0]<<24 | p[1]<<16 | p[2]<<8 | p[3]; }
static buf_t refpack(buf_t r) {
  if (r.n < 5 || r.d[0] != 0x10 || r.d[1] != 0xfb) return r;
  size_t n = (size_t)r.d[2]<<16 | r.d[3]<<8 | r.d[4], i = 5, o = 0;
  uint8_t *out = xm(n);
  while (i < r.n) {
    unsigned c = r.d[i++], a, b, v; size_t x = 0, k = 0, j = 0; int stop = 0;
    if (c >= 252) { x = c & 3; stop = 1; }
    else if (c >= 224) x = (c & 31) * 4 + 4;
    else if (c >= 192) { if (i + 3 > r.n) DIE("Bad RefPack"); a = r.d[i]; b = r.d[i+1]; v = r.d[i+2]; i += 3;
      x = c & 3; k = ((c & 12) << 6) + v + 5; j = ((size_t)(c & 16) << 12) + (a << 8) + b + 1; }
    else if (c >= 128) { if (i + 2 > r.n) DIE("Bad RefPack"); a = r.d[i]; b = r.d[i+1]; i += 2;
      x = a >> 6; k = (c & 63) + 4; j = ((a & 63) << 8) + b + 1; }
    else { if (i + 1 > r.n) DIE("Bad RefPack"); a = r.d[i++];
      x = c & 3; k = ((c & 28) >> 2) + 3; j = ((c & 96) << 3) + a + 1; }
    if (i + x > r.n || o + x + k > n) DIE("Bad RefPack");
    memcpy(out + o, r.d + i, x); o += x; i += x;
    if (k) { if (j > o) DIE("Bad RefPack offset"); while (k--) { out[o] = out[o-j]; o++; } }
    if (stop) break;
  }
  if (o != n) DIE("Bad RefPack length");
  free(r.d); return (buf_t){out, n};
}
static buf_t span(const char *game, J *ref) {
  const char *name = at(ref, 0)->str; long long off = at(ref, 1)->num, n = at(ref, 2)->num;
  char rel[128]; snprintf(rel, sizeof rel, "USRDIR/%s", name);
  char *path = join(game, rel); FILE *f = fopen(path, "rb");
  if (!f || off < 0 || n <= 0 || n > 128*1024*1024 || fseeko(f, off, SEEK_SET)) DIE("Cannot read %s", path);
  buf_t b = {xm(n), n};
  if (fread(b.d, 1, n, f) != (size_t)n) DIE("Short read: %s", path);
  fclose(f); free(path); return refpack(b);
}
static buf_t delta(buf_t s, buf_t d) {
  if (d.n < 10) DIE("Truncated delta");
  size_t a = be32(d.d + 2), b = be32(d.d + 6);
  if (!memcmp(d.d, "D2", 2)) {
    if (a + b > s.n) DIE("Wrong delta base size");
    size_t mid = d.n - 10; buf_t o = {xm(a + mid + b), a + mid + b};
    memcpy(o.d, s.d, a); memcpy(o.d + a, d.d + 10, mid); memcpy(o.d + a + mid, s.d + s.n - b, b); return o;
  }
  if (memcmp(d.d, "D1", 2) || a > (1u << 30)) DIE("Unknown delta");
  buf_t o = {xm(a), a}; memset(o.d, 0, a); memcpy(o.d, s.d, s.n < a ? s.n : a);
  size_t i = 10;
  while (b--) {
    if (i + 8 > d.n) DIE("Invalid delta");
    size_t p = be32(d.d + i), n = be32(d.d + i + 4); i += 8;
    if (p + n > a || i + n > d.n) DIE("Invalid delta");
    memcpy(o.d + p, d.d + i, n); i += n;
  }
  return o;
}
static void digest(buf_t b, char hex[65]) { sha_t s; sha_init(&s); sha_add(&s, b.d, b.n); sha_hex(&s, hex); }

static void copy_checked(const char *src, const char *dst, const char *want) {
  char hex[65];
  if (stream(src, dst, hex) < 0) DIE("Missing file: %s", src);
  if (want && strcmp(hex, want)) DIE("Integrity check failed: %s", src);
}

/* ---- auto-detect ---- */
static char mod_[1024], game_[1024];
static int exists(const char *d, const char *rel) {
  char p[1200]; struct stat st; snprintf(p, sizeof p, "%s/%s", d, rel); return !stat(p, &st);
}
static void scan(const char *d, int depth, const char *skip) {
  if ((mod_[0] && game_[0]) || !strcmp(d, skip)) return;
  if (!mod_[0] && exists(d, "game_manifest.json") && exists(d, "roster_manifest.json") && exists(d, "payload"))
    snprintf(mod_, sizeof mod_, "%s", d);
  if (!game_[0] && exists(d, "USRDIR/EBOOT.BIN") && exists(d, "USRDIR/data1.big")) {
    char p[1200], hex[65]; snprintf(p, sizeof p, "%s/USRDIR/EBOOT.BIN", d);
    if (mod_[0]) { J *m = jload(join(mod_, "game_manifest.json"));
      if (stream(p, NULL, hex) > 0 && !strcmp(hex, get(m, "eboot_sha256")->str)) snprintf(game_, sizeof game_, "%s", d); }
  }
  if (depth <= 0) return;
  DIR *h = opendir(d); if (!h) return;
  struct dirent *e;
  while ((e = readdir(h))) {
    if (e->d_name[0] == '.') continue;
    char p[1024]; struct stat st;
    if (snprintf(p, sizeof p, "%s/%s", d, e->d_name) >= (int)sizeof p) continue;
    if (!lstat(p, &st) && S_ISDIR(st.st_mode)) scan(p, depth - 1, skip);
  }
  closedir(h);
}

/* ---- unpack a DECRYPTED PS3 ISO (ISO9660/Joliet) ---- */
static void rd(FILE *f, uint64_t off, void *b, size_t n) {
  if (fseeko(f, off, SEEK_SET) || fread(b, 1, n, f) != n) DIE("ISO read failed (incomplete file?)");
}
static uint32_t le32(const uint8_t *p) { return p[0] | p[1]<<8 | p[2]<<16 | (uint32_t)p[3]<<24; }
static void iso_dir(FILE *f, uint32_t lba, uint32_t size, const char *out, int joliet, int depth) {
  if (depth > 12 || size > (16u << 20)) DIE("Bad ISO directory");
  uint8_t *d = xm(size); rd(f, (uint64_t)lba * 2048, d, size);
  char more[1024] = "";   /* file split across several extents */
  for (size_t i = 0; i < size; ) {
    uint8_t *r = d + i; size_t len = r[0];
    if (!len) { i = (i / 2048 + 1) * 2048; continue; }
    if (len < 34 || i + len > size || 33u + r[32] > len) DIE("Bad ISO record");
    i += len;
    if (r[32] == 1 && r[33] <= 1) continue;   /* . and .. */
    char name[256]; int n = 0;
    for (int k = joliet; k < r[32] && n < 255; k += 1 + joliet) { if (r[33+k] == ';') break; name[n++] = r[33+k]; }
    if (n && name[n-1] == '.') n--;
    name[n] = 0;
    if (!n || strchr(name, '/')) continue;
    char *p = join(out, name);
    uint32_t at_ = le32(r + 2), bytes = le32(r + 10);
    if (r[25] & 2) iso_dir(f, at_, bytes, p, joliet, depth + 1);
    else {
      mkparents(p); FILE *o = fopen(p, strcmp(more, p) ? "wb" : "ab"); if (!o) DIE("Cannot write %s", p);
      uint64_t pos = (uint64_t)at_ * 2048, left = bytes;
      while (left) { size_t c = left < sizeof io ? left : sizeof io; rd(f, pos, io, c);
        if (fwrite(io, 1, c, o) != c) DIE("Write failed (disk full?)"); pos += c; left -= c; }
      if (fclose(o)) DIE("Write failed (disk full?)");
      snprintf(more, sizeof more, "%s", (r[25] & 0x80) ? p : "");
    }
    free(p);
  }
  free(d);
}
/* returns 1 if the ISO was a BLUS30444 disc and got unpacked into out */
static int iso_unpack(const char *iso, const char *out) {
  FILE *f = fopen(iso, "rb"); if (!f) return 0;
  uint8_t v[2048], root[34]; int joliet = 0, have = 0; char id[2048];
  if (fseeko(f, 0x800, SEEK_SET) || fread(id, 1, sizeof id, f) != sizeof id || memcmp(id + 16, "BLUS-30444", 10)) { fclose(f); return 0; }
  for (int s = 16; s < 32; s++) {
    if (fseeko(f, (uint64_t)s * 2048, SEEK_SET) || fread(v, 1, sizeof v, f) != sizeof v || memcmp(v + 1, "CD001", 5) || v[0] == 255) break;
    if (v[0] == 1 && !have) { memcpy(root, v + 156, 34); have = 1; }
    if (v[0] == 2 && v[88] == '%' && v[89] == '/') { memcpy(root, v + 156, 34); have = 1; joliet = 1; }
  }
  if (!have) { fclose(f); return 0; }
  say(1, "Unpacking ISO (takes a while): %s", iso);
  iso_dir(f, le32(root + 2), le32(root + 10), out, joliet, 0);
  fclose(f); return 1;
}
static char iso_[1024];
static void find_iso(const char *d, int depth) {
  DIR *h = opendir(d); if (!h) return;
  struct dirent *e;
  while (!iso_[0] && (e = readdir(h))) {
    if (e->d_name[0] == '.') continue;
    char p[1024], id[16]; struct stat st; size_t n = strlen(e->d_name);
    if (snprintf(p, sizeof p, "%s/%s", d, e->d_name) >= (int)sizeof p || lstat(p, &st)) continue;
    if (S_ISDIR(st.st_mode)) { if (depth > 0) find_iso(p, depth - 1); continue; }
    if (n < 4 || strcasecmp(e->d_name + n - 4, ".iso")) continue;
    FILE *f = fopen(p, "rb"); if (!f) continue;
    if (!fseeko(f, 0x810, SEEK_SET) && fread(id, 1, 10, f) == 10 && !memcmp(id, "BLUS-30444", 10)) snprintf(iso_, sizeof iso_, "%s", p);
    fclose(f);
  }
  closedir(h);
}

int main(int argc, char **argv) {
  /* host testing only: argv[1]=search root, argv[2]=output */
  const char *out = argc > 2 ? argv[2] : "/data/homebrew/Output mod";
  static const char *roots[] = {"/data", "/mnt/usb0", "/mnt/usb1", "/mnt/usb2", "/mnt/usb3", "/mnt/ext0", "/mnt/ext1"};
  say(1, "Looking for the mod and your game...");
  for (int pass = 0; pass < 2; pass++) {   /* 2nd pass: game may be listed before the mod */
    if (argc > 1) scan(argv[1], 8, out);
    else for (size_t r = 0; r < sizeof roots / sizeof *roots; r++) scan(roots[r], 8, out);
  }
  if (!mod_[0]) DIE("Mod folder not found. Put it anywhere under /data");
  if (!game_[0]) {   /* no folder dump: try an ISO */
    if (argc > 1) find_iso(argv[1], 8);
    else for (size_t r = 0; r < sizeof roots / sizeof *roots; r++) find_iso(roots[r], 8);
    if (iso_[0]) {
      char *dir = argc > 2 ? join(argv[1], "unpacked") : strdup("/data/homebrew/BLUS30444 unpacked");
      if (iso_unpack(iso_, dir)) {
        J *m = jload(join(mod_, "game_manifest.json")); char hex[65], *g = join(dir, "PS3_GAME");
        if (stream(join(g, "USRDIR/EBOOT.BIN"), NULL, hex) < 0 || strcmp(hex, get(m, "eboot_sha256")->str))
          DIE("ISO unpacked but the game doesn't match. It must be a decrypted, unmodified USA dump");
        snprintf(game_, sizeof game_, "%s", g);
      }
    }
  }
  if (!game_[0]) DIE("Game not found. Need the USA BLUS30444 folder or decrypted ISO under /data or USB");
  const char *mod = mod_, *game = game_;
  char *lp = join(out, "mmr_log.txt"); mkparents(lp); logf_ = fopen(lp, "a");
  char *payload = join(mod, "payload"), *gd = join(out, "dev_hdd0/game/BLUS30444");

  J *m = jload(join(mod, "game_manifest.json"));
  char hex[65];
  say(1, "Mod: %s", mod); say(1, "Game: %s", game);
  if (stream(join(game, "USRDIR/EBOOT.BIN"), NULL, hex) < 0) DIE("No USRDIR/EBOOT.BIN. Line 2 must be the PS3_GAME folder");
  if (strcmp(hex, get(m, "eboot_sha256")->str)) DIE("Game is not the supported original USA BLUS30444");

  int total = 0, i = 0; for (J *e = get(m, "entries")->child; e; e = e->next) total++;
  for (J *e = get(m, "entries")->child; e; e = e->next) {
    const char *want = at(e, 0)->str, *kind = at(e, 2)->str; long long len = at(e, 1)->num;
    char *dst = join(gd, e->key);
    if (++i % 500 == 0) say(i % 2000 == 0, "%d / %d files", i, total);
    struct stat st;
    if (!stat(dst, &st) && st.st_size == len && stream(dst, NULL, hex) == len && !strcmp(hex, want)) { free(dst); continue; }
    J *arg = at(e, 3);
    if (!strcmp(kind, "copy") || !strcmp(kind, "blob")) {
      char *src = join(kind[0] == 'c' ? game : payload, arg->str);
      copy_checked(src, dst, want); free(src);
    } else {
      buf_t res;
      if (!strcmp(kind, "archive")) res = span(game, arg);
      else if (!strcmp(kind, "delta")) {
        J *base = at(arg, 1); buf_t old, d;
        if (!strcmp(at(arg, 0)->str, "archive")) old = span(game, base);
        else old.d = slurp(join(game, base->str), &old.n);
        digest(old, hex); if (strcmp(hex, at(e, 4)->str)) DIE("Wrong patch source: %s", e->key);
        d.d = slurp(join(payload, at(e, 5)->str), &d.n);
        res = delta(old, d); free(old.d); free(d.d);
      } else DIE("Unknown operation: %s", kind);
      digest(res, hex);
      if ((long long)res.n != len || strcmp(hex, want)) DIE("Integrity check failed: %s", e->key);
      mkparents(dst); FILE *o = fopen(dst, "wb");
      if (!o || fwrite(res.d, 1, res.n, o) != res.n || fclose(o)) DIE("Write failed (disk full?): %s", dst);
      free(res.d);
    }
    free(dst);
  }

  say(1, "Game files done. Adding roster and patches...");
  J *ro = jload(join(mod, "roster_manifest.json"));
  for (J *e = ro->child; e; e = e->next) {
    char a[512], b[512];
    snprintf(a, sizeof a, "roster/BLUS304440200/%s", e->key);
    snprintf(b, sizeof b, "dev_hdd0/home/00000001/savedata/BLUS304440200/%s", e->key);
    copy_checked(join(mod, a), join(out, b), e->str);
  }
  copy_checked(join(mod, "patches/BLUS30444_patch.yml"), join(out, "patches/BLUS30444_patch.yml"), NULL);
  copy_checked(join(mod, "patches/patch_config.BLUS30444.fragment.yml"), join(out, "config/patch_config.BLUS30444.fragment.yml"), NULL);
  say(1, "DONE. Files are in %s", out);
  return 0;
}
