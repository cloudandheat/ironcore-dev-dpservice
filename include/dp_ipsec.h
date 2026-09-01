#ifndef __INCLUDE_DP_IPSEC_H__
#define __INCLUDE_DP_IPSEC_H__

#include "dp_error.h"
#include "dp_ipaddr.h"
#include <rte_common.h>
#include <rte_ip6.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#include <rte_ipsec_sad.h>
#include <rte_security.h>
#include <rte_acl.h>

#define MAX_SAD_ENTRIES_SPI_ONLY 100
#define MAX_SAD_ENTRIES_SPI_DIP 100
#define MAX_SAD_ENTRIES_SPI_DIP_SIP 100

#define DP_IPSEC_SA_PACKETS_HARD_LIMIT UINT64_MAX - 1       // in order to avoid sqn doubling the max must be that
#define DP_IPSEC_SA_PACKETS_SOFT_LIMIT UINT64_MAX - 1000000 // warn 1 mio packages before hard limit?
#define DP_IPSEC_SA_BYTES_HARD_LIMIT 4718592000 // I have no idea, use the value cisco apparently uses - https://community.cisco.com/t5/vpn/ipsec-sa-lifetime-kilobyte-disabled/td-p/4617541
#define DP_IPSEC_SA_BYTES_SOFT_LIMIT 3718592000 // warn 1.6 GB ahead no idea if that is plenty
#define DP_IPSEC_SA_MINIMUM_REPLAY_WINDOW_SIZE_RFC4304 32
#define DP_IPSEC_SA_DEFAULT_REPLAY_WINDOW_SIZE_RFC4304 64 // rfc4303 - 3.4.3 - last paragraph

#define DP_IPSEC_AES_GCM_NONCE_LENGTH 12 // IV in sense of AES_GCM is 12 Byte -> 4 Byte Salt + 8 Byte IV https://datatracker.ietf.org/doc/html/rfc4106#section-3.1
#define DP_IPSEC_AES_GCM_ICV_LENGTH 16 // As per https://datatracker.ietf.org/doc/html/rfc4106#section-6
#define DP_IPSEC_AES_GCM_AAD_LENGTH 12 // SPI + SQN HIGH + SQN LOW - https://datatracker.ietf.org/doc/html/rfc4106#section-5

// hard-coded AES-256 Key (32 bytes) for testing
//[[maybe_unused]] static uint8_t aes_256_key[32] = {
//    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
//    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
//    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
//    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42
//};
//
//[[maybe_unused]] static uint32_t dummy_sa_salt = 0x42424242;
//
//[[maybe_unused]] static const uint32_t dummy_sa_spi = 4711;
//[[maybe_unused]] static const uint32_t dummy_sa_spi_in = 4712;

//[[maybe_unused]] static uint8_t dummy_sip[16] = {0xa, 0x64, 0x1, 0x1, 
//                                                0x00, 0x00, 0x00, 0x00,
//                                                0x00, 0x00, 0x00, 0x00,
//                                                0x00, 0x00, 0x00, 0x00};                                                
//                                                
//[[maybe_unused]] static uint8_t dummy_dip[16] = {0xa, 0x64, 0x2, 0x66, 
//                                                0x00, 0x00, 0x00, 0x00,
//                                                0x00, 0x00, 0x00, 0x00,
//                                                0x00, 0x00, 0x00, 0x00};
 
// SPD Data structures 

#define DP_IPSEC_MAX_SPD_IPV6_RULES 1000

enum dp_sp_action {
    DP_IPSEC_SPD_ACTION_BYPASS = 0, 
    DP_IPSEC_SPD_ACTION_DISCARD, 
    DP_IPSEC_SPD_ACTION_PROTECT
};

enum dp_ipsec_sa_direction {
    DP_IPSEC_INGRESS = 0,
    DP_IPSEC_EGRESS
};

/**
 * @brief Key for SPD hashtable. 
    Must be able to distinguish incoming and outgoing connections and correlated SPIs or actions.
 */
struct __rte_packed_begin dp_spd_key {
    struct rte_ipv6_addr src;
    struct rte_ipv6_addr dst;
    uint32_t vni;
}__rte_packed_end;

/**
 * @brief Entry for SPD hashtable. Value associated to struct dp_spd_key.
 * 
 */
struct dp_spd_entry {
    enum dp_sp_action action;
    uint32_t spi;
};

struct __rte_packed_begin spi_to_spd_key {
    uint32_t spi;
}__rte_packed_end;

/**
 * @brief Whole SPD consists of hashtable and array of entries. 
    Hashtable maps to table of entries.
 */
struct dp_spd {
    struct rte_hash * spd_hashtb;   //table to get index for spd_entries based on dp_spd_key
    struct dp_spd_entry *spd_entries; //table containing dp_spd_entries
    //TODO - reverse lookup also part of this?
};

struct global_crypto_ctx {
    struct rte_mempool *crypto_sym_sess_mp;
    struct rte_mempool *op_mp;
    uint8_t cdev_id;
    struct rte_ipsec_sad *sad;
    struct dp_spd *spd;
};

struct dp_ipsec_sa{
    uint32_t spi;
    struct rte_ipsec_sa *rte_sa;
    //TODO - this wants to become a queue, list, array, something that can house multiple entries
    struct rte_ipsec_session *ipsec_sessions; 
};

/**
 * @brief Initializes the cryptodevice and data strutures necessary for ipsec operations
 * 
 * @return int DP_OK on sucess, DP_ERROR otherwise
 */
int dp_ipsec_init(void);

/**
 * @brief Closes the cryptodev, releases the mempools and the global crypto context.
 * 
 * @return int 
 */
int dp_ipsec_fini(void);

//initialite the crypto device
void dp_ipsec_init_crypto_device(struct global_crypto_ctx *global_ctx);

//initialize SAD and SPD
void dp_ipsec_initalize_dbs(struct global_crypto_ctx *global_ctx);

//create Security Association Database (SAD)
struct rte_ipsec_sad * create_sad(void);

/**
 * @brief Creates the global Security Policy Database as rte_hash table
 * 
 * @return struct rte_hash* 
 */
struct rte_hash * create_spd(void);

/**
 * @brief Add an entry to the Security Policy Database
 * 
 * @param spd pointer to global dp_spd with pointers to rte_hash and dp_spd_entries tables 
 * @param key key for new entry in hashtable
 * @param entry struct dp_spd_entry* entry to store in dp_spd_entries table 
 * @return int 
 */
int add_spd_entry(struct dp_spd* spd, struct dp_spd_key* key, struct dp_spd_entry *entry);

int add_global_spd_entry(struct dp_spd_key* key, struct dp_spd_entry *entry);

/**
 * @brief Retrieve an entry to the Security Policy Database
 * 
 * @param spd pointer to global dp_spd with pointers to rte_hash and dp_spd_entries tables 
 * @param key key for new entry in hashtable
 * @return struct dp_spd_entry* entry retrieved from dp_spd_entries table
 */
struct dp_spd_entry* lookup_spd_entry(struct dp_spd* spd, struct dp_spd_key* key);

struct dp_spd_entry* lookup_global_spd_entry(struct dp_spd_key* key);
struct dp_spd_entry* lookup_spd_entry_with_spi(uint32_t spi);

/**
 * @brief Checks if an SPD entry uses the SPI. 
 * 
 * @param key 
 * @return int
 *  - DP_OK if not busy, negative value otherwise  
 *  - -EBUSY if SPI is in use
 *  - -ENOENT if no entry exists for the SPI
 *  - -EINVAL if lookup parameters were invalid
 */
int check_spi_in_use(uint32_t spi);


/**
 * @brief Deletes the key in the reverse lookup from SPI to SPD entry.
 * 
 * @param spi 
 * @return int DP_OK if entry deleted
 *  - -ENOENT if no entry exists for the SPI
 *  - -EINVAL if lookup parameters were invalid
 */
int delete_reverse_lookup_spi_to_spd(uint32_t spi);


void dp_list_sas(void);


//create Security Association (SA) and add to SAD
void create_sa(uint32_t spi, uint32_t salt, enum rte_security_ipsec_sa_direction sa_direction, 
        uint8_t *key, uint16_t keylen);

/**
 * @brief Fills the ipsec_xform struct with default values
 * 
 * @param ipsec_xform struct to fill
 * @param spi 
 * @param salt 
 * @param sa_direction 
 */
void fill_ipsec_xform(struct rte_security_ipsec_xform *ipsec_xform, uint32_t spi, 
        uint32_t salt, enum rte_security_ipsec_sa_direction sa_direction);

/**
 * @brief Lookup a SA in the SAD retrieved via the ctx object.
 * 
 * @param spi 
 * @param global_ctx 
 * @return void* pointer to DP own SA obtained from SAD, NULL if not found
 */
void * lookup_sa(uint32_t spi, struct global_crypto_ctx *global_ctx);

/**
 * @brief Searches the global SAD for a given SPI.
 * 
 * @param spi 
 * @return void* 
 */
void * lookup_sa_in_global_sad(uint32_t spi);

/**
 * @brief Delete a SA from the SAD
 * 
 * @param spi 
 * @return int 
 */
int delete_sa(uint32_t spi);

/**
 * @brief Fill a AES-GCM-256 aead-xform object for a new SA for ESP transport mode
 * 
 * @param aead_xform 
 * @param crypto_operation 
 * @param key 
 * @param key_len 
 */
void create_aes_config(struct rte_crypto_sym_xform *aead_xform,
                  enum rte_crypto_aead_operation crypto_operation,
                  uint8_t *key, uint16_t key_len);


//Debug helper to print an SPD key
void print_spd_key_info(struct dp_spd_key * key);

#ifdef __cplusplus
}
#endif
#endif
