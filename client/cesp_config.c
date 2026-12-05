/**
 * @file cesp_config.c
 * @brief WireGuard-style .conf profile parser and Ed25519 keygen for c-esp VPN client.
 */
#include "cesp_config.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *trim_inplace(char *s) {
    char *end;
    while (*s && isspace((unsigned char)*s)) s++;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) {
        *--end = '\0';
    }
    return s;
}

static int str_eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_hex(const char *hex, uint8_t *out, size_t expected_len) {
    size_t i;
    if (strlen(hex) != expected_len * 2u) return -1;
    for (i = 0u; i < expected_len; ++i) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

uint32_t cesp_prefix_to_mask(uint8_t prefix_len) {
    if (prefix_len == 0u) return 0u;
    if (prefix_len >= 32u) return 0xFFFFFFFFu;
    return 0xFFFFFFFFu << (32u - prefix_len);
}

void cesp_format_ipv4(uint32_t ip, char out[16]) {
    snprintf(out, 16u, "%u.%u.%u.%u",
             (unsigned)((ip >> 24) & 0xFFu),
             (unsigned)((ip >> 16) & 0xFFu),
             (unsigned)((ip >> 8) & 0xFFu),
             (unsigned)(ip & 0xFFu));
}

int cesp_parse_ipv4(const char *s, uint32_t *out) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    char extra = '\0';
    if (sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return -1;
    if (a > 255u || b > 255u || c > 255u || d > 255u) return -1;
    *out = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
    return 0;
}

int cesp_parse_cidr(const char *s, cesp_cidr_t *out) {
    char buf[64];
    char *slash;
    uint32_t ip = 0u;
    unsigned prefix = 32u;

    if (strlen(s) >= sizeof(buf)) return -1;
    strcpy(buf, s);
    slash = strchr(buf, '/');
    if (slash != NULL) {
        *slash++ = '\0';
        if (*slash == '\0') return -1;
        prefix = (unsigned)strtoul(slash, NULL, 10);
        if (prefix > 32u) return -1;
    }
    if (cesp_parse_ipv4(trim_inplace(buf), &ip) != 0) return -1;
    out->prefix_len = (uint8_t)prefix;
    out->network    = ip & cesp_prefix_to_mask((uint8_t)prefix);
    return 0;
}

static int parse_bool(const char *v) {
    return (str_eq_ci(v, "on") || str_eq_ci(v, "true") ||
            str_eq_ci(v, "yes") || strcmp(v, "1") == 0);
}

int cesp_profile_load(const char *path, cesp_vpn_profile_t *out, char *err_buf, size_t err_cap) {
    FILE *f;
    char line[512];
    int section = 0; /* 1 = Interface, 2 = Peer */
    int lineno = 0;

    if (path == NULL || out == NULL) return -1;
    memset(out, 0, sizeof(*out));
    strcpy(out->adapter_name, "c-esp VPN");
    out->endpoint_port     = 4500u;
    out->mtu               = 1380u;
    out->aead              = ESP_IKE_AEAD_AES256_GCM;
    out->kem               = ESP_IKE_KEM_X25519;
    out->addke1            = ESP_IKE_KEM_MLKEM768_IANA;
    out->enable_mobike     = 1;
    out->enable_killswitch = 0;
    out->rekey_seconds     = 3600u;
    out->ike_rekey_seconds = 14400u;
    out->dpd_seconds       = 20u;

    f = fopen(path, "r");
    if (f == NULL) {
        if (err_buf) snprintf(err_buf, err_cap, "Cannot open profile: %s", path);
        return -1;
    }

    while (fgets(line, (int)sizeof(line), f) != NULL) {
        char *p, *eq, *k, *v, *hash;
        lineno++;
        hash = strchr(line, '#');
        if (hash) *hash = '\0';
        p = trim_inplace(line);
        if (*p == '\0') continue;

        if (*p == '[') {
            if (str_eq_ci(p, "[Interface]")) {
                section = 1;
            } else if (str_eq_ci(p, "[Peer]")) {
                section = 2;
            } else {
                if (err_buf) snprintf(err_buf, err_cap, "Line %d: unknown section %s", lineno, p);
                fclose(f);
                return -1;
            }
            continue;
        }

        eq = strchr(p, '=');
        if (eq == NULL) {
            if (err_buf) snprintf(err_buf, err_cap, "Line %d: expected Key = Value", lineno);
            fclose(f);
            return -1;
        }
        *eq = '\0';
        k = trim_inplace(p);
        v = trim_inplace(eq + 1);

        if (section == 1) {
            if (str_eq_ci(k, "Adapter")) {
                snprintf(out->adapter_name, sizeof(out->adapter_name), "%s", v);
            } else if (str_eq_ci(k, "Identity")) {
                snprintf(out->local_id, sizeof(out->local_id), "%s", v);
            } else if (str_eq_ci(k, "PrivateKey")) {
                if (parse_hex(v, out->local_ed25519_seed, 32u) != 0) {
                    if (err_buf) snprintf(err_buf, err_cap, "Line %d: PrivateKey must be 64 hex chars", lineno);
                    fclose(f);
                    return -1;
                }
                out->has_local_ed25519 = 1;
            } else if (str_eq_ci(k, "Address")) {
                cesp_cidr_t c;
                if (cesp_parse_cidr(v, &c) != 0) {
                    if (err_buf) snprintf(err_buf, err_cap, "Line %d: invalid Address %s", lineno, v);
                    fclose(f);
                    return -1;
                }
                /* Keep exact host IP (not masked network) */
                {
                    char tmp[64];
                    char *sl;
                    snprintf(tmp, sizeof(tmp), "%s", v);
                    sl = strchr(tmp, '/');
                    if (sl) *sl = '\0';
                    (void)cesp_parse_ipv4(trim_inplace(tmp), &out->static_ip);
                    out->static_prefix_len = c.prefix_len;
                }
            } else if (str_eq_ci(k, "DNS")) {
                char *tok = v;
                while (*tok && out->static_dns_count < 2u) {
                    char *comma = strchr(tok, ',');
                    if (comma) *comma = '\0';
                    if (cesp_parse_ipv4(trim_inplace(tok), &out->static_dns[out->static_dns_count]) == 0) {
                        out->static_dns_count++;
                    }
                    if (!comma) break;
                    tok = comma + 1;
                }
            } else if (str_eq_ci(k, "MTU")) {
                unsigned m = (unsigned)strtoul(v, NULL, 10);
                if (m >= 576u && m <= 1500u) out->mtu = (uint16_t)m;
            }
        } else if (section == 2) {
            if (str_eq_ci(k, "Endpoint")) {
                char *colon = strrchr(v, ':');
                if (colon != NULL) {
                    *colon++ = '\0';
                    out->endpoint_port = (uint16_t)strtoul(colon, NULL, 10);
                }
                snprintf(out->endpoint_host, sizeof(out->endpoint_host), "%s", trim_inplace(v));
            } else if (str_eq_ci(k, "Identity")) {
                snprintf(out->peer_id, sizeof(out->peer_id), "%s", v);
            } else if (str_eq_ci(k, "PublicKey")) {
                if (parse_hex(v, out->peer_ed25519_pk, 32u) != 0) {
                    if (err_buf) snprintf(err_buf, err_cap, "Line %d: PublicKey must be 64 hex chars", lineno);
                    fclose(f);
                    return -1;
                }
                out->has_peer_ed25519 = 1;
            } else if (str_eq_ci(k, "PreSharedKey")) {
                size_t len = strlen(v);
                if (len == 0u || len > ESP_IKE_MAX_PSK_SIZE) {
                    if (err_buf) snprintf(err_buf, err_cap, "Line %d: invalid PreSharedKey length", lineno);
                    fclose(f);
                    return -1;
                }
                memcpy(out->psk, v, len);
                out->psk_len = len;
            } else if (str_eq_ci(k, "Cipher")) {
                if (str_eq_ci(v, "aes256-gcm") || str_eq_ci(v, "aes-gcm") || str_eq_ci(v, "aes")) {
                    out->aead = ESP_IKE_AEAD_AES256_GCM;
                } else if (str_eq_ci(v, "chacha20-poly1305") || str_eq_ci(v, "chacha20") || str_eq_ci(v, "chacha")) {
                    out->aead = ESP_IKE_AEAD_CHACHA20_POLY1305;
                } else {
                    if (err_buf) snprintf(err_buf, err_cap, "Line %d: unknown Cipher %s", lineno, v);
                    fclose(f);
                    return -1;
                }
            } else if (str_eq_ci(k, "PostQuantum")) {
                if (str_eq_ci(v, "mlkem768") || str_eq_ci(v, "rfc9370") || str_eq_ci(v, "on")) {
                    out->kem    = ESP_IKE_KEM_X25519;
                    out->addke1 = ESP_IKE_KEM_MLKEM768_IANA;
                } else if (str_eq_ci(v, "xwing")) {
                    out->kem    = ESP_IKE_KEM_XWING;
                    out->addke1 = ESP_IKE_KEM_NONE;
                } else if (str_eq_ci(v, "off") || str_eq_ci(v, "none")) {
                    out->kem    = ESP_IKE_KEM_X25519;
                    out->addke1 = ESP_IKE_KEM_NONE;
                } else {
                    if (err_buf) snprintf(err_buf, err_cap, "Line %d: unknown PostQuantum %s", lineno, v);
                    fclose(f);
                    return -1;
                }
            } else if (str_eq_ci(k, "AllowedIPs")) {
                char *tok = v;
                while (*tok && out->allowed_ip_count < CESP_MAX_ALLOWED_IPS) {
                    char *comma = strchr(tok, ',');
                    if (comma) *comma = '\0';
                    if (cesp_parse_cidr(trim_inplace(tok), &out->allowed_ips[out->allowed_ip_count]) != 0) {
                        if (err_buf) snprintf(err_buf, err_cap, "Line %d: invalid AllowedIPs entry", lineno);
                        fclose(f);
                        return -1;
                    }
                    out->allowed_ip_count++;
                    if (!comma) break;
                    tok = comma + 1;
                }
            } else if (str_eq_ci(k, "MOBIKE")) {
                out->enable_mobike = parse_bool(v);
            } else if (str_eq_ci(k, "KillSwitch")) {
                out->enable_killswitch = parse_bool(v);
            } else if (str_eq_ci(k, "RekeySeconds")) {
                out->rekey_seconds = (uint32_t)strtoul(v, NULL, 10);
            } else if (str_eq_ci(k, "IkeRekeySeconds")) {
                out->ike_rekey_seconds = (uint32_t)strtoul(v, NULL, 10);
            } else if (str_eq_ci(k, "DpdSeconds")) {
                out->dpd_seconds = (uint32_t)strtoul(v, NULL, 10);
            }
        }
    }
    fclose(f);

    if (out->endpoint_host[0] == '\0') {
        if (err_buf) snprintf(err_buf, err_cap, "Missing [Peer] Endpoint");
        return -1;
    }
    if (out->local_id[0] == '\0') strcpy(out->local_id, "client.c-esp.vpn");
    if (out->peer_id[0] == '\0')  strcpy(out->peer_id, "server.c-esp.vpn");
    if (out->allowed_ip_count == 0u) {
        out->allowed_ips[0].network    = 0u;
        out->allowed_ips[0].prefix_len = 0u;
        out->allowed_ip_count          = 1u;
    }
    if (!(out->has_local_ed25519 && out->has_peer_ed25519) && out->psk_len == 0u) {
        if (err_buf) snprintf(err_buf, err_cap, "Configure either Ed25519 (PrivateKey+PublicKey) or PreSharedKey");
        return -1;
    }
    return 0;
}

void cesp_profile_wipe(cesp_vpn_profile_t *p) {
    if (p != NULL) {
        esp_secure_zero(p, sizeof(*p));
    }
}

static void print_hex(const uint8_t *buf, size_t len) {
    size_t i;
    for (i = 0u; i < len; ++i) {
        printf("%02x", (unsigned)buf[i]);
    }
}

static void print_base64(const uint8_t *in, size_t len) {
    static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i;
    for (i = 0u; i < len; i += 3u) {
        uint32_t v = ((uint32_t)in[i] << 16);
        if (i + 1u < len) v |= ((uint32_t)in[i + 1u] << 8);
        if (i + 2u < len) v |= (uint32_t)in[i + 2u];
        putchar(B64[(v >> 18) & 63u]);
        putchar(B64[(v >> 12) & 63u]);
        putchar((i + 1u < len) ? B64[(v >> 6) & 63u] : '=');
        putchar((i + 2u < len) ? B64[v & 63u] : '=');
    }
}

int cesp_print_ed25519_keygen(esp_ike_rng_fn rng, void *rng_ctx) {
    static const uint8_t SPKI_PREFIX[12] = {
        0x30u, 0x2Au, 0x30u, 0x05u, 0x06u, 0x03u, 0x2Bu, 0x65u, 0x70u, 0x03u, 0x21u, 0x00u
    };
    uint8_t seed[32], pk[32], spki[44];
    if (rng(rng_ctx, seed, sizeof(seed)) != 0) {
        fprintf(stderr, "[ERR] CSPRNG failed\n");
        return -1;
    }
    esp_ike_ed25519_derive_pk(seed, pk);
    memcpy(spki, SPKI_PREFIX, sizeof(SPKI_PREFIX));
    memcpy(spki + sizeof(SPKI_PREFIX), pk, 32u);

    printf("# Paste into [Interface] of your client .conf:\n");
    printf("PrivateKey = "); print_hex(seed, 32u); putchar('\n');
    printf("# Share / pin as [Peer] PublicKey:\n");
    printf("PublicKey  = "); print_hex(pk, 32u); putchar('\n');
    printf("\n# Paste into /etc/swanctl/pubkey/client.pem on your strongSwan 6.0 server:\n");
    printf("-----BEGIN PUBLIC KEY-----\n");
    print_base64(spki, sizeof(spki));
    printf("\n-----END PUBLIC KEY-----\n");

    esp_secure_zero(seed, sizeof(seed));
    return 0;
}
