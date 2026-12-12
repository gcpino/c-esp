/**
 * @file esp_ikev2.h
 * @brief Zero-allocation Sans-IO RFC 7296 IKEv2 control plane with strongSwan-compatible
 *        wire framing, PRF_HMAC_SHA2_256, RFC 8031 X25519, X-Wing (ML-KEM-768 + X25519)
 *        hybrid PQ KEM, DPD, retransmission timers, Notify handling, and SPD TS narrowing.
 *
 * Standards:
 *   - RFC 7296: Internet Key Exchange Protocol Version 2 (IKEv2)
 *   - RFC 4868: Using HMAC-SHA-256 with IPsec (PRF_HMAC_SHA2_256)
 *   - RFC 5282: Using Authenticated Encryption Algorithms with IKEv2
 *   - RFC 7634: ChaCha20-Poly1305 AEAD in IKEv2 & IPsec (ENCR ID 28)
 *   - RFC 4106: AES-256-GCM AEAD in IPsec / IKEv2 (ENCR ID 20)
 *   - RFC 8031: Curve25519 in IKEv2 (KE/DH Group 31)
 *   - draft-connolly-cfrg-xwing-kem: X-Wing (ML-KEM-768 + X25519) hybrid PQ KEM
 */
#ifndef ESP_IKEV2_H
#define ESP_IKEV2_H

#include "esp/esp.h"
#include "xwing/xwing.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Wire size of the RFC 7296 IKEv2 fixed header. */
#define ESP_IKE_HDR_SIZE          28u

/** @brief IKEv2 version byte (major=2, minor=0). */
#define ESP_IKE_VERSION           0x20u

/** @brief Nonce length in bytes (RFC 7296 §3.9: 16..256 bytes). */
#define ESP_IKE_NONCE_SIZE        32u

/** @brief Maximum Pre-Shared Key length in bytes. */
#define ESP_IKE_MAX_PSK_SIZE      64u

/** @brief Maximum peer identity length in bytes. */
#define ESP_IKE_MAX_ID_SIZE       64u

/** @brief Recommended output buffer size for IKEv2 messages (supports X-Wing KE payloads). */
#define ESP_IKE_MAX_MSG_SIZE      2048u

/** @brief Default maximum retransmit attempts before declaring peer dead. */
#define ESP_IKE_DEFAULT_MAX_RETX  5u

/** @brief RFC 3948 Non-ESP Marker size (4 zero bytes) prepended to IKEv2 on UDP/4500. */
#define ESP_IKE_NATT_MARKER_SIZE  4u

/** @brief RFC 3948 §2.3 NAT-T keepalive 1-byte payload value (0xFF). */
#define ESP_IKE_NAT_KEEPALIVE_BYTE 0xFFu

/** @brief Default RFC 3948 NAT keepalive interval (20 seconds in nanoseconds). */
#define ESP_IKE_DEFAULT_NAT_KA_NS 20000000000ULL

/** @brief RFC 7383 IKEv2 Fragmentation limits (zero-allocation static bounds). */
#define ESP_IKE_MAX_FRAGS         8u
#define ESP_IKE_MIN_FRAG_SIZE     128u

/** @brief IKEv2 Exchange Types (RFC 7296 §3.1). */
typedef enum {
    ESP_IKE_EXCH_SA_INIT         = 34u,
    ESP_IKE_EXCH_AUTH            = 35u,
    ESP_IKE_EXCH_CREATE_CHILD_SA = 36u,
    ESP_IKE_EXCH_INFORMATIONAL   = 37u,
    ESP_IKE_EXCH_INTERMEDIATE    = 43u  /**< RFC 9242 / RFC 9370 IKE_INTERMEDIATE. */
} esp_ike_exchange_t;

/** @brief IKEv2 Payload Types (RFC 7296 §3.2). */
typedef enum {
    ESP_IKE_PAYLOAD_NONE   = 0u,
    ESP_IKE_PAYLOAD_SA     = 33u,
    ESP_IKE_PAYLOAD_KE     = 34u,
    ESP_IKE_PAYLOAD_IDI    = 35u,
    ESP_IKE_PAYLOAD_IDR    = 36u,
    ESP_IKE_PAYLOAD_AUTH   = 39u,
    ESP_IKE_PAYLOAD_NONCE  = 40u,
    ESP_IKE_PAYLOAD_NOTIFY = 41u,
    ESP_IKE_PAYLOAD_DELETE = 42u,
    ESP_IKE_PAYLOAD_TSI    = 44u,
    ESP_IKE_PAYLOAD_TSR    = 45u,
    ESP_IKE_PAYLOAD_SK     = 46u,
    ESP_IKE_PAYLOAD_CP     = 47u, /**< RFC 7296 §3.15 Configuration Payload. */
    ESP_IKE_PAYLOAD_SKF    = 53u  /**< RFC 7383 Encrypted Fragment payload. */
} esp_ike_payload_t;

/** @brief Standard RFC 7296 §3.10.1 Notify Message Types. */
typedef enum {
    ESP_IKE_NOTIFY_NONE                         = 0u,
    ESP_IKE_NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD = 1u,
    ESP_IKE_NOTIFY_INVALID_SYNTAX               = 7u,
    ESP_IKE_NOTIFY_NO_PROPOSAL_CHOSEN           = 14u,
    ESP_IKE_NOTIFY_INVALID_KE_PAYLOAD           = 17u,
    ESP_IKE_NOTIFY_AUTHENTICATION_FAILED        = 24u,
    ESP_IKE_NOTIFY_TS_UNACCEPTABLE              = 38u,
    ESP_IKE_NOTIFY_TEMPORARY_FAILURE            = 43u, /**< RFC 7296 §2.25. */
    ESP_IKE_NOTIFY_NAT_DETECTION_SOURCE_IP      = 16388u,
    ESP_IKE_NOTIFY_NAT_DETECTION_DESTINATION_IP = 16389u,
    ESP_IKE_NOTIFY_COOKIE                       = 16390u, /**< RFC 7296 §2.6. */
    ESP_IKE_NOTIFY_REKEY_SA                     = 16393u,
    ESP_IKE_NOTIFY_MOBIKE_SUPPORTED             = 16396u, /**< RFC 4555 §3.4. */
    ESP_IKE_NOTIFY_COOKIE2                      = 16398u, /**< RFC 4555 §3.10. */
    ESP_IKE_NOTIFY_UPDATE_SA_ADDRESSES          = 16400u, /**< RFC 4555 §3.5. */
    ESP_IKE_NOTIFY_FRAGMENTATION_SUPPORTED      = 16430u, /**< RFC 7383 §2.4. */
    ESP_IKE_NOTIFY_SIGNATURE_HASH_ALGORITHMS    = 16431u, /**< RFC 7427 §4. */
    ESP_IKE_NOTIFY_INTERMEDIATE_EXCH_SUPPORTED  = 16438u  /**< RFC 9242 §3.2. */
} esp_ike_notify_t;

/** @brief Supported IANA AEAD Transform IDs for IKEv2 SK and Child ESP SAs. */
typedef enum {
    ESP_IKE_AEAD_CHACHA20_POLY1305 = 28u, /**< RFC 7634 ENCR_CHACHA20_POLY1305. */
    ESP_IKE_AEAD_AES256_GCM        = 20u  /**< RFC 5282 ENCR_AES_GCM_16 (256-bit). */
} esp_ike_aead_t;

/** @brief Supported Key Exchange / KEM Transform IDs. */
typedef enum {
    ESP_IKE_KEM_NONE          = 0u,      /**< Disabled (for optional ADDKE1). */
    ESP_IKE_KEM_X25519        = 31u,     /**< RFC 8031 Curve25519 raw DH (strongSwan compatible). */
    ESP_IKE_KEM_MLKEM768_IANA = 36u,     /**< IANA ML-KEM-768 for RFC 9370 ADDKE / strongSwan 6.0. */
    ESP_IKE_KEM_MLKEM768      = 0x8001u, /**< NIST FIPS 203 ML-KEM-768 (private-use ID). */
    ESP_IKE_KEM_XWING         = 0x8002u  /**< CFRG X-Wing hybrid PQ KEM (private-use ID). */
} esp_ike_kem_t;

/** @brief IKEv2 Identification Types (RFC 7296 §3.5). */
typedef enum {
    ESP_IKE_ID_FQDN   = 2u,  /**< ID_FQDN (e.g. "initiator.example.com"). */
    ESP_IKE_ID_KEY_ID = 11u  /**< ID_KEY_ID (opaque octet string). */
} esp_ike_id_type_t;

/** @brief Peer role in the IKEv2 handshake. */
typedef enum {
    ESP_IKE_ROLE_INITIATOR = 0,
    ESP_IKE_ROLE_RESPONDER = 1
} esp_ike_role_t;

/** @brief Peer authentication method for IKE_AUTH (RFC 7296 / RFC 7427). */
typedef enum {
    ESP_IKE_AUTH_PSK     = 0, /**< RFC 7296 §2.15 Shared Key MIC (AUTH_METHOD = 2). */
    ESP_IKE_AUTH_ED25519 = 1  /**< RFC 7427 Digital Signature Ed25519 (AUTH_METHOD = 14, raw 32B pinned keys). */
} esp_ike_auth_method_t;

/** @brief Deterministic IKEv2 session state machine states. */
typedef enum {
    ESP_IKE_STATE_UNINITIALIZED = 0,
    ESP_IKE_STATE_IDLE          = 1, /**< Configured; ready to start or accept IKE_SA_INIT. */
    ESP_IKE_STATE_INIT_SENT     = 2, /**< Initiator sent IKE_SA_INIT, awaiting response. */
    ESP_IKE_STATE_INIT_DONE         = 3, /**< Responder replied to IKE_SA_INIT, awaiting IKE_AUTH/INTERMEDIATE. */
    ESP_IKE_STATE_INTERMEDIATE_SENT = 4, /**< Initiator sent RFC 9370 IKE_INTERMEDIATE, awaiting reply. */
    ESP_IKE_STATE_INTERMEDIATE_DONE = 5, /**< Responder replied to IKE_INTERMEDIATE, awaiting IKE_AUTH. */
    ESP_IKE_STATE_AUTH_SENT         = 6, /**< Initiator sent IKE_AUTH, awaiting response. */
    ESP_IKE_STATE_ESTABLISHED       = 7, /**< IKE SA & Child ESP SAs active and installed. */
    ESP_IKE_STATE_REKEY_SENT        = 8, /**< Initiator sent CREATE_CHILD_SA, awaiting response. */
    ESP_IKE_STATE_CLOSED            = 9  /**< Session torn down and keys wiped. */
} esp_ike_state_t;

/** @brief Return status codes for IKEv2 control-plane operations. */
typedef enum {
    ESP_IKE_OK                   =  0,
    ESP_IKE_ERR_INVALID_ARG      = -1,
    ESP_IKE_ERR_INVALID_STATE    = -2,
    ESP_IKE_ERR_BUFFER_TOO_SMALL = -3,
    ESP_IKE_ERR_MALFORMED        = -4,
    ESP_IKE_ERR_BAD_SPI          = -5,
    ESP_IKE_ERR_BAD_MSG_ID       = -6,
    ESP_IKE_ERR_UNSUPPORTED      = -7,
    ESP_IKE_ERR_CRYPTO           = -8,
    ESP_IKE_ERR_AUTH_FAILED      = -9,
    ESP_IKE_ERR_RNG_FAILED       = -10,
    ESP_IKE_ERR_ESP_INSTALL      = -11,
    ESP_IKE_ERR_TS_UNACCEPTABLE  = -12,
    ESP_IKE_ERR_CRITICAL_PAYLOAD = -13
} esp_ike_err_t;

/** @brief Events emitted by `esp_ike_recv()` and `esp_ike_poll()`. */
typedef enum {
    ESP_IKE_EVENT_NONE             = 0,
    ESP_IKE_EVENT_SA_ESTABLISHED   = 1, /**< Initial Child ESP SAs installed in `esp_context_t`. */
    ESP_IKE_EVENT_CHILD_SA_REKEYED = 2, /**< Fresh PFS Child ESP SAs installed via `esp_sa_rekey()`. */
    ESP_IKE_EVENT_CLOSED           = 3, /**< Peer requested SA deletion; context wiped. */
    ESP_IKE_EVENT_RETRANSMIT       = 4, /**< `esp_ike_poll()` emitted a retransmitted request. */
    ESP_IKE_EVENT_DPD_SENT         = 5, /**< `esp_ike_poll()` emitted a DPD liveness probe. */
    ESP_IKE_EVENT_DPD_OK           = 6, /**< Peer answered our DPD probe; link confirmed live. */
    ESP_IKE_EVENT_PEER_DEAD        = 7, /**< Max retransmits exceeded; IKE & ESP contexts wiped. */
    ESP_IKE_EVENT_NAT_KEEPALIVE    = 8,  /**< 1-byte 0xFF RFC 3948 NAT keepalive sent or received. */
    ESP_IKE_EVENT_FRAGMENT_RECV    = 9,  /**< Authenticated RFC 7383 SKF stored; awaiting remaining fragments. */
    ESP_IKE_EVENT_MOBIKE_UPDATED   = 10, /**< RFC 4555 MOBIKE address update authenticated/confirmed. */
    ESP_IKE_EVENT_IKE_REKEYED      = 11  /**< RFC 7296 §2.18 IKE SA keys & SPIs rotated. */
} esp_ike_event_t;

/**
 * @brief Caller-supplied CSPRNG callback (keeps library freestanding / 0 OS symbols).
 * @return 0 on success, non-zero on entropy failure.
 */
typedef int (*esp_ike_rng_fn)(void *user_ctx, uint8_t *out, size_t len);

/**
 * @brief RFC 7296 §3.13.1 IPv4 Traffic Selector range (0.0.0.0-255.255.255.255 if all-zero).
 */
typedef struct {
    uint8_t  ip_proto;     /**< 0 = ANY protocol. */
    uint16_t start_port;   /**< Host byte order (0 = ANY). */
    uint16_t end_port;     /**< Host byte order (65535 = ANY). */
    uint32_t start_addr;   /**< IPv4 address in host byte order. */
    uint32_t end_addr;     /**< IPv4 address in host byte order. */
} esp_ike_ts_t;

/**
 * @brief Static configuration for initializing an `esp_ike_ctx_t`.
 */
typedef struct {
    esp_ike_role_t    role;
    esp_ike_aead_t    aead;             /**< AEAD suite for IKE SK and Child ESP SAs. */
    esp_ike_kem_t     kem;              /**< Primary KEM / DH group (X25519, ML-KEM-768, or X-Wing). */
    esp_ike_kem_t     addke1;           /**< Optional RFC 9370 ADDKE1 KEM (e.g. ESP_IKE_KEM_MLKEM768_IANA). */
    esp_ike_id_type_t id_type;          /**< Identity type (0 defaults to ESP_IKE_ID_FQDN). */
    esp_ike_auth_method_t auth_method;  /**< 0 = PSK (default), 1 = RFC 7427 Ed25519 raw public key. */
    const uint8_t    *psk;              /**< Pre-shared authentication key bytes (required for PSK). */
    size_t            psk_len;          /**< PSK length (1..ESP_IKE_MAX_PSK_SIZE). */
    const uint8_t    *local_ed25519_seed; /**< 32-byte RFC 8032 private seed (required for ED25519). */
    const uint8_t    *peer_ed25519_pk;    /**< 32-byte pinned peer public key (required for ED25519). */
    const uint8_t    *local_id;         /**< Local identity bytes. */
    size_t            local_id_len;     /**< Local identity length (1..ESP_IKE_MAX_ID_SIZE). */
    const uint8_t    *peer_id;          /**< Expected peer identity bytes. */
    size_t            peer_id_len;      /**< Expected peer identity length (1..ESP_IKE_MAX_ID_SIZE). */
    esp_ike_ts_t      local_ts;         /**< Local IPv4 traffic selector (zero = 0.0.0.0/0). */
    esp_ike_ts_t      remote_ts;        /**< Remote IPv4 traffic selector (zero = 0.0.0.0/0). */
    esp_spd_t        *spd;              /**< Optional SPD table auto-updated with narrowed TS + SPI. */
    esp_sa_lifetime_t child_lifetime;   /**< Lifetime applied to auto-installed Child ESP SAs. */
    uint64_t          rekey_overlap_ns; /**< Inbound overlap window for make-before-break rekey. */
    uint64_t          retransmit_base_ns; /**< Base retransmit timeout in ns (0 = disabled). */
    uint8_t           max_retransmits;  /**< Max retransmits before PEER_DEAD (0 = default 5). */
    uint64_t          dpd_interval_ns;  /**< Idle DPD liveness probe interval in ns (0 = disabled). */
    uint8_t           enable_natt;      /**< 1 to enable RFC 3948 NAT-T (UDP/4500 marker + NAT_DETECTION). */
    uint32_t          local_ip;         /**< Local IPv4 address (host order) for NAT_DETECTION hash. */
    uint16_t          local_port;       /**< Local UDP port (host order, e.g. 4500) for NAT_DETECTION. */
    uint32_t          peer_ip;          /**< Peer IPv4 address (host order) for NAT_DETECTION hash. */
    uint16_t          peer_port;        /**< Peer UDP port (host order, e.g. 4500) for NAT_DETECTION. */
    uint64_t          nat_keepalive_interval_ns; /**< NAT keepalive interval (0 = 20s when enable_natt=1). */
    uint16_t          max_frag_size;    /**< RFC 7383 max UDP payload bytes (0 = disabled; >= 128 enables). */
    uint8_t           enable_mobike;    /**< 1 to negotiate RFC 4555 MOBIKE roaming. */
    uint8_t           request_virtual_ip; /**< 1 to send RFC 7296 §3.15 CP(CFG_REQUEST) for IP/DNS. */
    esp_ike_rng_fn    rng;              /**< CSPRNG callback. */
    void             *rng_ctx;          /**< Opaque context passed to `rng`. */
} esp_ike_config_t;

/**
 * @brief Freestanding SHA-256 state for RFC 4868 PRF_HMAC_SHA2_256.
 */
typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buf_len;
} esp_ike_sha256_ctx_t;

/**
 * @brief Streaming HMAC-SHA256 context used for zero-buffer RFC 7296 §2.15 AUTH signing.
 */
typedef struct {
    esp_ike_sha256_ctx_t inner;
    uint8_t              opad_key[64];
} esp_ike_hmac_ctx_t;

/**
 * @brief Complete caller-allocated Sans-IO IKEv2 control-plane context.
 */
typedef struct {
    esp_context_t     *esp;             /**< Attached c-esp data-plane context. */
    esp_spd_t         *spd;             /**< Optional attached SPD table for auto-binding. */
    esp_ike_state_t    state;
    esp_ike_role_t     role;
    esp_ike_aead_t     aead;
    esp_ike_kem_t      kem;
    esp_ike_kem_t      addke1;
    uint8_t            intermediate_negotiated;
    uint8_t            pending_int_key_update;
    uint8_t            pending_int_ss[32];
    uint8_t            pending_ike_rekey_update;
    uint8_t            pending_rekey_ss[32];
    uint8_t            pending_rekey_ni[ESP_IKE_NONCE_SIZE];
    uint8_t            pending_rekey_nr[ESP_IKE_NONCE_SIZE];
    uint64_t           pending_rekey_spi_i;
    uint64_t           pending_rekey_spi_r;
    uint8_t            int_auth_i[32];  /**< RFC 9242 §3.3.2 IntAuth for Initiator's IKE_INTERMEDIATE. */
    uint8_t            int_auth_r[32];  /**< RFC 9242 §3.3.2 IntAuth for Responder's IKE_INTERMEDIATE. */
    esp_ike_id_type_t  id_type;
    esp_ike_auth_method_t auth_method;

    /* IKE SA identifiers and sequence tracking */
    uint64_t           spi_i;
    uint64_t           spi_r;
    uint32_t           next_tx_msg_id;
    uint32_t           next_rx_msg_id;

    /* Negotiated proposal number, Child SA SPIs, and rekeyed SPI */
    uint8_t            selected_proposal_num;
    uint32_t           local_child_spi;
    uint32_t           peer_child_spi;
    uint32_t           rekeyed_peer_spi; /**< Populated from N(REKEY_SA) during CREATE_CHILD_SA. */

    /* Last Notify received from peer (for diagnostics / INVALID_KE_PAYLOAD) */
    uint16_t           last_notify_type;
    uint16_t           peer_preferred_kem;

    /* Authentication & traffic selector policy + negotiated narrowed TS */
    uint8_t            psk[ESP_IKE_MAX_PSK_SIZE];
    size_t             psk_len;
    uint8_t            local_ed25519_seed[32];
    uint8_t            local_ed25519_pk[32];
    uint8_t            peer_ed25519_pk[32];
    uint8_t            local_id[ESP_IKE_MAX_ID_SIZE];
    size_t             local_id_len;
    uint8_t            peer_id[ESP_IKE_MAX_ID_SIZE];
    size_t             peer_id_len;
    esp_ike_ts_t       local_ts;
    esp_ike_ts_t       remote_ts;
    esp_ike_ts_t       negotiated_tsi;
    esp_ike_ts_t       negotiated_tsr;

    /* Child SA installation policy */
    esp_sa_lifetime_t  child_lifetime;
    uint64_t           rekey_overlap_ns;

    /* Sans-IO Retransmission, DPD & NAT-T (RFC 3948) state */
    uint64_t           retransmit_base_ns;
    uint64_t           dpd_interval_ns;
    uint64_t           nat_keepalive_interval_ns;
    uint64_t           last_tx_ns;
    uint64_t           last_rx_ns;
    uint64_t           last_nat_ka_ns;
    uint64_t           next_retransmit_ns;
    uint8_t            max_retransmits;
    uint8_t            retransmit_count;
    uint8_t            awaiting_reply;
    uint8_t            dpd_pending;
    uint8_t            enable_natt;
    uint8_t            enable_mobike;
    uint8_t            mobike_negotiated;
    uint8_t            mobike_pending;
    uint8_t            nat_detected_local;
    uint8_t            nat_detected_peer;
    uint32_t           local_ip;
    uint16_t           local_port;
    uint32_t           peer_ip;
    uint16_t           peer_port;
    uint32_t           dpd_msg_id;
    uint32_t           mobike_msg_id;
    uint8_t            request_virtual_ip;
    uint32_t           assigned_ip;         /**< RFC 7296 §3.15 INTERNAL_IP4_ADDRESS (host order). */
    uint32_t           assigned_netmask;    /**< RFC 7296 §3.15 INTERNAL_IP4_NETMASK (host order). */
    uint32_t           assigned_dns[2];     /**< RFC 7296 §3.15 INTERNAL_IP4_DNS (host order). */
    uint8_t            assigned_dns_count;
    uint8_t            init_cookie[64];     /**< RFC 7296 §2.6 DoS protection cookie. */
    size_t             init_cookie_len;
    uint8_t            init_retry_count;
    uint8_t            mobike_cookie2[16];  /**< RFC 4555 §3.10 MOBIKE return-routability COOKIE2. */
    uint8_t            mobike_cookie2_valid;
    uint8_t            rx_cookie2[16];
    uint8_t            rx_cookie2_valid;
    uint8_t            ike_rekey_pending;   /**< 1 while awaiting CREATE_CHILD_SA IKE_SA rekey reply. */
    uint64_t           new_ike_spi_i;
    uint32_t           ike_rekey_count;
    uint8_t            last_tx_buf[ESP_IKE_MAX_MSG_SIZE];
    size_t             last_tx_len;

    /* RFC 7296 §2.1 Responder last-response cache (retransmit on lost reply) */
    uint8_t            last_resp_valid;
    uint8_t            last_resp_exch;
    uint8_t            last_resp_fragmented;
    uint32_t           last_resp_msg_id;
    size_t             last_resp_len;
    uint8_t            last_resp_buf[ESP_IKE_MAX_MSG_SIZE];

    /* Caller-injected RNG */
    esp_ike_rng_fn     rng;
    void              *rng_ctx;

    /* Handshake ephemeral state (wiped when no longer needed) */
    uint8_t            nonce_i[ESP_IKE_NONCE_SIZE];
    uint8_t            nonce_r[ESP_IKE_NONCE_SIZE];
    uint8_t            kem_sk[XW_KEM_MAX_SK_BYTES];
    size_t             kem_sk_len;
    esp_ike_hmac_ctx_t auth_i_hmac;     /**< Running HMAC-SHA256 over Initiator's IKE_SA_INIT. */
    esp_ike_hmac_ctx_t auth_r_hmac;     /**< Running HMAC-SHA256 over Responder's IKE_SA_INIT. */
    uint8_t            init_msg_i[ESP_IKE_MAX_MSG_SIZE]; /**< Saved raw IKE_SA_INIT req for Ed25519. */
    size_t             init_msg_i_len;
    uint8_t            init_msg_r[ESP_IKE_MAX_MSG_SIZE]; /**< Saved raw IKE_SA_INIT resp for Ed25519. */
    size_t             init_msg_r_len;

    /* Derived IKE SA key material (RFC 7296 §2.14 / RFC 5282 §5.1) */
    uint8_t            sk_d[32];        /**< Key derivation key for Child SAs. */
    uint8_t            sk_ei[32];       /**< Initiator->Responder AEAD encryption key. */
    uint8_t            sk_ei_salt[4];   /**< Initiator->Responder AEAD salt. */
    uint8_t            sk_er[32];       /**< Responder->Initiator AEAD encryption key. */
    uint8_t            sk_er_salt[4];   /**< Responder->Initiator AEAD salt. */
    uint8_t            sk_pi[32];       /**< Initiator AUTH payload PRF key. */
    uint8_t            sk_pr[32];       /**< Responder AUTH payload PRF key. */

    /* Monotonic 64-bit IV counter for IKE SK / SKF payloads */
    uint64_t           sk_tx_iv;

    /* RFC 7383 IKEv2 Message Fragmentation state (zero dynamic allocation) */
    uint16_t           max_frag_size;
    uint8_t            frag_negotiated;
    uint8_t            tx_frag_exch;
    uint8_t            tx_frag_flags;
    uint8_t            tx_frag_first_pl;
    uint8_t            tx_frag_next;       /**< Next 1-based fragment to emit (0 = none pending). */
    uint8_t            tx_frag_total;
    uint8_t            tx_req_fragmented;  /**< 1 if active in-flight request is fragmented (for retransmit). */
    uint32_t           tx_frag_msg_id;
    size_t             tx_frag_plain_len;
    uint8_t            tx_frag_plain[ESP_IKE_MAX_MSG_SIZE];

    uint32_t           rx_frag_msg_id;
    uint8_t            rx_frag_exch;
    uint8_t            rx_frag_first_pl;
    uint8_t            rx_frag_total;
    uint8_t            rx_frag_mask;       /**< Bitmask of authenticated fragments received (1..8). */
    uint8_t            rx_reassembled_ready;
    uint16_t           rx_frag_used;
    uint16_t           rx_frag_off[ESP_IKE_MAX_FRAGS];
    uint16_t           rx_frag_len[ESP_IKE_MAX_FRAGS];
    uint8_t            rx_frag_buf[ESP_IKE_MAX_MSG_SIZE];
    uint8_t            scratch[ESP_IKE_MAX_MSG_SIZE]; /**< Shared scratch buffer to keep MCU task stacks small. */

    /* Counters for observability */
    uint32_t           rekey_count;
} esp_ike_ctx_t;

/**
 * @brief Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.
 */
void esp_ike_ed25519_derive_pk(const uint8_t seed[32], uint8_t out_pk[32]);

/**
 * @brief Demux helper for a shared RFC 3948 UDP/4500 socket.
 * @return 1 if `udp_payload` is an IKEv2 message (4-byte 0x00000000 Non-ESP Marker) or
 *         1-byte 0xFF NAT keepalive, 0 if it is an ESP packet (SPI >= 256).
 */
int esp_ike_is_natt_ike(const uint8_t *udp_payload, size_t len);

/**
 * @brief Compute the RFC 7296 §2.9 intersection (narrowing) of two IPv4 Traffic Selectors.
 * @return `ESP_IKE_OK` on non-empty intersection, `ESP_IKE_ERR_TS_UNACCEPTABLE` if disjoint.
 */
esp_ike_err_t esp_ike_ts_narrow(const esp_ike_ts_t *a, const esp_ike_ts_t *b, esp_ike_ts_t *out);

/**
 * @brief Initialize an IKEv2 control-plane context and attach it to an `esp_context_t`.
 */
esp_ike_err_t esp_ike_init(esp_ike_ctx_t *ike, esp_context_t *esp, const esp_ike_config_t *cfg);

/**
 * @brief Cryptographically zero all IKEv2 keys, nonces, KEM secrets, and PSK material.
 */
void esp_ike_wipe(esp_ike_ctx_t *ike);

/**
 * @brief Initiator: build RFC 7296 `IKE_SA_INIT` request with Proposal/Transform SA, KE, and Ni.
 */
esp_ike_err_t esp_ike_initiate(esp_ike_ctx_t *ike, uint8_t *out_buf, size_t out_cap, size_t *out_len);

/**
 * @brief Process an inbound RFC 7296 IKEv2 wire message, advance the state machine, emit a
 *        response or error Notify packet when required, and automatically install/rekey Child ESP SAs.
 */
esp_ike_err_t esp_ike_recv(esp_ike_ctx_t *ike,
                           const uint8_t *in_buf, size_t in_len,
                           uint64_t now_ns,
                           uint8_t *out_buf, size_t out_cap, size_t *out_len,
                           esp_ike_event_t *out_event);

/**
 * @brief Emit the next pending RFC 7383 Encrypted Fragment (SKF) packet, if any.
 *
 * When fragmentation is negotiated and an outbound encrypted message exceeds `max_frag_size`,
 * `esp_ike_recv()`, `esp_ike_rekey_child_sa()`, or `esp_ike_close()` emits fragment 1 and
 * callers drain fragments 2..N in a loop until `*out_len == 0`.
 */
esp_ike_err_t esp_ike_next_fragment(esp_ike_ctx_t *ike,
                                    uint8_t *out_buf, size_t out_cap, size_t *out_len);

/**
 * @brief Advance Sans-IO retransmission backoff and DPD liveness timers.
 *
 * Emits a retransmitted request (`ESP_IKE_EVENT_RETRANSMIT`), an empty encrypted `INFORMATIONAL`
 * DPD probe (`ESP_IKE_EVENT_DPD_SENT`), or tears down the session (`ESP_IKE_EVENT_PEER_DEAD`)
 * when `max_retransmits` is exceeded.
 */
esp_ike_err_t esp_ike_poll(esp_ike_ctx_t *ike, uint64_t now_ns,
                           uint64_t *out_next_deadline_ns,
                           uint8_t *out_buf, size_t out_cap, size_t *out_len,
                           esp_ike_event_t *out_event);

/**
 * @brief Initiate a PFS `CREATE_CHILD_SA` rekey exchange (RFC 7296 §1.3.3) with `N(REKEY_SA)`.
 */
esp_ike_err_t esp_ike_rekey_child_sa(esp_ike_ctx_t *ike,
                                     uint8_t *out_buf, size_t out_cap, size_t *out_len);

/**
 * @brief Initiate an RFC 7296 §2.18 `CREATE_CHILD_SA` IKE_SA rekey (rotates IKE SPIs & SK_* keys).
 */
esp_ike_err_t esp_ike_rekey_ike_sa(esp_ike_ctx_t *ike,
                                   uint8_t *out_buf, size_t out_cap, size_t *out_len);

/**
 * @brief Initiate an RFC 4555 MOBIKE `UPDATE_SA_ADDRESSES` exchange after local IP/port roaming.
 */
esp_ike_err_t esp_ike_update_addresses(esp_ike_ctx_t *ike,
                                       uint32_t new_local_ip, uint16_t new_local_port,
                                       uint8_t *out_buf, size_t out_cap, size_t *out_len);

/**
 * @brief Initiate an authenticated `INFORMATIONAL` delete exchange to close the IKE SA and wipe keys.
 */
esp_ike_err_t esp_ike_close(esp_ike_ctx_t *ike,
                            uint8_t *out_buf, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* ESP_IKEV2_H */
