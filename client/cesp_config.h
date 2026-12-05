/**
 * @file cesp_config.h
 * @brief WireGuard-style .conf profile parser and Ed25519 keygen for c-esp VPN client.
 */
#ifndef CESP_CLIENT_CONFIG_H
#define CESP_CLIENT_CONFIG_H

#include "esp/esp_ikev2.h"
#include <stddef.h>
#include <stdint.h>

#define CESP_MAX_ALLOWED_IPS 16u

typedef struct {
    uint32_t network;    /* Host byte order */
    uint8_t  prefix_len; /* 0..32 */
} cesp_cidr_t;

typedef struct {
    /* [Interface] */
    char     adapter_name[64];
    char     local_id[ESP_IKE_MAX_ID_SIZE + 1];
    uint8_t  local_ed25519_seed[32];
    int      has_local_ed25519;
    uint32_t static_ip;          /* 0 = request via IKEv2 CP(CFG_REQUEST) */
    uint8_t  static_prefix_len;
    uint32_t static_dns[2];
    uint8_t  static_dns_count;
    uint16_t mtu;

    /* [Peer] */
    char     endpoint_host[128];
    uint16_t endpoint_port;
    char     peer_id[ESP_IKE_MAX_ID_SIZE + 1];
    uint8_t  peer_ed25519_pk[32];
    int      has_peer_ed25519;
    uint8_t  psk[ESP_IKE_MAX_PSK_SIZE];
    size_t   psk_len;

    esp_ike_aead_t aead;
    esp_ike_kem_t  kem;
    esp_ike_kem_t  addke1;

    cesp_cidr_t allowed_ips[CESP_MAX_ALLOWED_IPS];
    size_t      allowed_ip_count;

    int      enable_mobike;
    int      enable_killswitch;
    uint32_t rekey_seconds;
    uint32_t ike_rekey_seconds;
    uint32_t dpd_seconds;
} cesp_vpn_profile_t;

/** Load a WireGuard-style .conf profile from disk. Returns 0 on success, -1 on error. */
int cesp_profile_load(const char *path, cesp_vpn_profile_t *out, char *err_buf, size_t err_cap);

/** Wipe sensitive keys from a loaded profile. */
void cesp_profile_wipe(cesp_vpn_profile_t *p);

/** Format a host-byte-order IPv4 address as "a.b.c.d". */
void cesp_format_ipv4(uint32_t ip, char out[16]);

/** Parse "a.b.c.d" into host-byte-order uint32_t. Returns 0 on success. */
int cesp_parse_ipv4(const char *s, uint32_t *out);

/** Parse "a.b.c.d/prefix" into cesp_cidr_t. Returns 0 on success. */
int cesp_parse_cidr(const char *s, cesp_cidr_t *out);

/** Convert prefix_len (0..32) to host-byte-order IPv4 netmask. */
uint32_t cesp_prefix_to_mask(uint8_t prefix_len);

/** Generate and print a fresh Ed25519 keypair (hex + strongSwan SPKI PEM). */
int cesp_print_ed25519_keygen(esp_ike_rng_fn rng, void *rng_ctx);

#endif /* CESP_CLIENT_CONFIG_H */
