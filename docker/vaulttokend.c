/*
 * vaulttokend -- Ironveil Systems "VaultToken" internal session-token
 * service, v2. Rolled-in-house, same as everything else here: tokens
 * are AES-128-ECB(username_block || role_block), no MAC, no chaining.
 * ECB encrypts each 16-byte block independently under the same key --
 * the same plaintext block always produces the same ciphertext block,
 * no matter which token it's sliced out of. That's the whole bug:
 * register an account whose username happens to BE "admin" (padded to
 * 16 bytes), and the ciphertext block you get back for that username
 * is byte-for-byte identical to what a real admin token's role block
 * would look like. Splice it into your own token's role slot and the
 * server has no way to tell -- there's nothing chaining the blocks
 * together, and nothing authenticating the token as a whole.
 *
 * CTF_SECRET/CTF_BOX_ID are read once at startup and used to derive
 * flags via the same HMAC-SHA256 scheme as flags/generate_flags.py.
 * The AES key below is NOT derived from CTF_SECRET -- the whole point
 * of this box is that recovering it is unnecessary, so it's just a
 * fixed in-binary key, same for every deployment.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7422
#define BLOCK 16

static const unsigned char AES_KEY[16] = {
    0x56, 0x61, 0x75, 0x6c, 0x74, 0x2d, 0x4b, 0x65,
    0x79, 0x2d, 0x4c, 0x65, 0x67, 0x61, 0x63, 0x79
};

/* Left in from a pre-audit debug build -- never referenced by any
 * real logic, but still linked into .rodata, so `strings` on the
 * binary finds it with zero reversing required. The flag substring is
 * exactly 15 bytes ("HLC{" + 10 hex chars + "}"), same trick as
 * fieldlinkd's DEBUG_BUILD_TAG: entrypoint.sh binary-patches it in
 * place once CTF_SECRET is actually known. */
static const char *DEBUG_BUILD_TAG = "crypto_mode=AES-128-ECB(legacy,pre-audit) HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "ironveil-beginner-vaulttoken";

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void send_line(int fd, const char *s) {
    write(fd, s, strlen(s));
}

/* ECB-encrypt exactly 32 bytes (two independent 16-byte blocks, no
 * chaining, no padding) -> 32 bytes ciphertext. */
static void ecb_encrypt32(const unsigned char *in32, unsigned char *out32) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, AES_KEY, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_EncryptUpdate(ctx, out32, &len1, in32, 32);
    EVP_EncryptFinal_ex(ctx, out32 + len1, &len2);
    EVP_CIPHER_CTX_free(ctx);
}

static void ecb_decrypt32(const unsigned char *in32, unsigned char *out32) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0;
    EVP_DecryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, AES_KEY, NULL);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_DecryptUpdate(ctx, out32, &len1, in32, 32);
    EVP_DecryptFinal_ex(ctx, out32 + len1, &len2);
    EVP_CIPHER_CTX_free(ctx);
}

static void hex_encode(const unsigned char *bin, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + i * 2, "%02x", bin[i]);
    out[n * 2] = '\0';
}

static int hex_decode(const char *hex, unsigned char *out, size_t outsz) {
    size_t hl = strlen(hex);
    if (hl != outsz * 2) return -1;
    for (size_t i = 0; i < outsz; i++) {
        unsigned int b;
        if (sscanf(hex + i * 2, "%2x", &b) != 1) return -1;
        out[i] = (unsigned char)b;
    }
    return 0;
}

/* Build a 32-byte plaintext block: 16-byte field, null-padded/truncated. */
static void pack_field(const char *s, unsigned char *out16) {
    memset(out16, 0, BLOCK);
    size_t n = strlen(s);
    if (n > BLOCK) n = BLOCK;
    memcpy(out16, s, n);
}

static void handle_client(int fd) {
    char f1[64], f2[64], f3[64], f4[64], f5[64];
    hlc_flag(1, f1, sizeof(f1));
    hlc_flag(2, f2, sizeof(f2));
    hlc_flag(3, f3, sizeof(f3));
    hlc_flag(4, f4, sizeof(f4));
    hlc_flag(5, f5, sizeof(f5));

    char banner[512];
    snprintf(banner, sizeof(banner),
        "=== IRONVEIL VAULTTOKEN v2 ===\n"
        "Internal session-token service. Authorized staff only.\n"
        "Recon flag: %s\n"
        "Commands: HELP, REGISTER <username>, WHOAMI <token>, STATUS, ADMIN <token>\n",
        f1);
    send_line(fd, banner);

    char buf[1024];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r')) n--;
        buf[n] = '\0';

        char reply[1024];
        char cmd[32] = {0}, arg[256] = {0};
        sscanf(buf, "%31s %255[^\n]", cmd, arg);

        if (strcmp(cmd, "HELP") == 0) {
            snprintf(reply, sizeof(reply),
                "REGISTER <username>  -- issue yourself a token, role=user\n"
                "WHOAMI <token>        -- decode a token's username/role\n"
                "STATUS                -- service health\n"
                "ADMIN <token>         -- admin-only operations\n");
        } else if (strcmp(cmd, "REGISTER") == 0) {
            if (strlen(arg) == 0 || strlen(arg) > BLOCK) {
                snprintf(reply, sizeof(reply), "ERR username must be 1-%d chars\n", BLOCK);
            } else {
                unsigned char plain[32], cipher[32];
                pack_field(arg, plain);
                pack_field("user", plain + BLOCK);
                ecb_encrypt32(plain, cipher);
                char hex[65];
                hex_encode(cipher, 32, hex);
                snprintf(reply, sizeof(reply), "token: %s\n", hex);
            }
        } else if (strcmp(cmd, "STATUS") == 0) {
            snprintf(reply, sizeof(reply), "Status: NOMINAL.\nFlag: %s\n", f3);
        } else if (strcmp(cmd, "WHOAMI") == 0) {
            unsigned char cipher[32], plain[32];
            if (hex_decode(arg, cipher, 32) != 0) {
                snprintf(reply, sizeof(reply), "ERR bad token\n");
            } else {
                ecb_decrypt32(cipher, plain);
                char uname[BLOCK + 1] = {0}, role[BLOCK + 1] = {0};
                memcpy(uname, plain, BLOCK);
                memcpy(role, plain + BLOCK, BLOCK);
                snprintf(reply, sizeof(reply), "username=%s role=%s\nFlag: %s\n", uname, role, f4);
            }
        } else if (strcmp(cmd, "ADMIN") == 0) {
            unsigned char cipher[32], plain[32];
            if (hex_decode(arg, cipher, 32) != 0) {
                snprintf(reply, sizeof(reply), "ERR bad token\n");
            } else {
                ecb_decrypt32(cipher, plain);
                char role[BLOCK + 1] = {0};
                memcpy(role, plain + BLOCK, BLOCK);
                if (strcmp(role, "admin") == 0) {
                    snprintf(reply, sizeof(reply),
                        "ACCESS GRANTED. ops creds: svc_vaulttoken / Vault-Vouch-3!\nFlag: %s\n", f5);
                } else {
                    snprintf(reply, sizeof(reply), "ERR ACCESS DENIED (role=%s)\n", role);
                }
            }
        } else {
            snprintf(reply, sizeof(reply), "ERR UNKNOWN COMMAND\n");
        }
        write(fd, reply, strlen(reply));
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "vaulttokend listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
