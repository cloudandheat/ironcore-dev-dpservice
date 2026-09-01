#include "dp_ipsec.h"
#include "rte_memory.h"

//remove me
#include "nodes/crypto_node.h"

//handle with mempool?
#include "rte_malloc.h"
#include <asm-generic/errno-base.h>
#include <endian.h>
#include <netinet/in.h>
#include <rte_acl.h>
#include <rte_byteorder.h>
#include <rte_debug.h>
#include <rte_ip6.h>
#include <rte_ipsec_sa.h>
#include <rte_ipsec_sad.h>
#include <rte_lcore.h>
#include <rte_memzone.h>
#include <stdint.h>
#include <string.h>
#include "dpdk_layer.h"
#include "dp_log.h"
#include <rte_hash.h>
#include <rte_jhash.h>

static struct rte_ipsec_sad *global_sad;
static const struct rte_memzone *global_crypto_mz;
static struct rte_hash *dp_spd_hashtb; //hash table to go from {dst_vni, dst_ip} to {action, spi}
static struct rte_hash *reverse_lookup_spi_to_spd;
static struct dp_spd_entry dp_spd_entries[DP_IPSEC_MAX_SPD_IPV6_RULES]; //stores the {action, spi} structs
static struct dp_spd global_spd;

int dp_ipsec_init(void){
    int ret = DP_OK;

    global_crypto_mz = rte_memzone_reserve("global_crypto_ctx", 
                                sizeof(struct global_crypto_ctx), 
                                rte_socket_id(), 
                                0);
    if (global_crypto_mz == NULL) {
        rte_panic("Failed to reserve global crypto config memory\n");
    }

    struct global_crypto_ctx *ctx = (struct global_crypto_ctx *) global_crypto_mz->addr;
    //TODO - error handling
    dp_ipsec_init_crypto_device(ctx);
    dp_ipsec_initalize_dbs(ctx);

    return ret;
}

int dp_ipsec_fini(void){
    struct global_crypto_ctx *ctx = (struct global_crypto_ctx *) global_crypto_mz->addr;
    rte_cryptodev_stop(ctx->cdev_id);
    int ret = rte_cryptodev_close(ctx->cdev_id);
    if (ret < 0) {
        rte_panic("Failed to close cryptodev device %u with error-code: %d\n", ctx->cdev_id, ret);
    }
    rte_mempool_free(ctx->op_mp);
    rte_mempool_free(ctx->crypto_sym_sess_mp);
    rte_ipsec_sad_destroy(ctx->sad);
    rte_memzone_free(global_crypto_mz);
    return DP_OK;
}

void
create_aes_config(struct rte_crypto_sym_xform *aead_xform,
                  enum rte_crypto_aead_operation crypto_operation,
                  uint8_t *key, uint16_t key_len)
{
    aead_xform->next = NULL;
    aead_xform->type = RTE_CRYPTO_SYM_XFORM_AEAD;
    aead_xform->aead.algo = RTE_CRYPTO_AEAD_AES_GCM;
    aead_xform->aead.op = crypto_operation;
    aead_xform->aead.key.data = key;
    aead_xform->aead.key.length = key_len;
    aead_xform->aead.iv.offset = IV_OFFSET; //IV offset in the operation object
    aead_xform->aead.iv.length = DP_IPSEC_AES_GCM_NONCE_LENGTH;  // IV-length for GCM - not to be confused with 8B IV in package that is the extended Seqence Num!
    aead_xform->aead.digest_length = DP_IPSEC_AES_GCM_ICV_LENGTH; //length of digest/tag
    aead_xform->aead.aad_length = DP_IPSEC_AES_GCM_AAD_LENGTH; //length of additional data
}


struct rte_ipsec_sad * create_sad(void){

    struct rte_ipsec_sad_conf sad_conf ={ 0 };
    //which socket gets the table
    sad_conf.socket_id = SOCKET_ID_ANY;
    //how many entires per type
    sad_conf.max_sa[RTE_IPSEC_SAD_SPI_ONLY] = MAX_SAD_ENTRIES_SPI_ONLY;
    sad_conf.max_sa[RTE_IPSEC_SAD_SPI_DIP] = MAX_SAD_ENTRIES_SPI_DIP;
    sad_conf.max_sa[RTE_IPSEC_SAD_SPI_DIP_SIP] = MAX_SAD_ENTRIES_SPI_DIP_SIP;
    //flags 
    //  - rw concurrency sounds good since multipe lcores may read and the grpc path will write
    //  - TODO - IPV6 - Flag to create SAD with ipv6 dip and sip addresses - let's see?
    sad_conf.flags = RTE_IPSEC_SAD_FLAG_IPV6 & RTE_IPSEC_SAD_FLAG_RW_CONCURRENCY;
    global_sad = rte_ipsec_sad_create("global_dpservice_sad", &sad_conf);
    return global_sad;

}

void fill_ipsec_xform(struct rte_security_ipsec_xform *ipsec_xform, uint32_t spi, 
        uint32_t salt, enum rte_security_ipsec_sa_direction sa_direction){

    ipsec_xform->spi = spi;
    ipsec_xform->salt = salt;

    //options that define the SA
    //maybe I can skip all values that are only for tunnel mode? - TODO
    //find reasonable values for lifetime and replay_win_sz - TODO
    ipsec_xform->options.esn = 1; //use extended sequence numbers
    ipsec_xform->options.udp_encap = 0; //don't do encapsualtion in udp packets
    //don't copy anything, we're not handling encapsulation
    ipsec_xform->options.copy_dscp = 0;
    ipsec_xform->options.copy_flabel = 0;
    ipsec_xform->options.copy_df = 0;
    ipsec_xform->options.dec_ttl = 0; //done in prior steps
    ipsec_xform->options.ecn = 0; //not handling congestion
    ipsec_xform->options.stats = 1; //why not collect stats for SA ?
    ipsec_xform->options.iv_gen_disable = 1; //disables (1) generation of IV in PMD ~> use the one the application provides - this will need to be 0 if we do NIC offloading, I suppose
    ipsec_xform->options.tunnel_hdr_verify = RTE_SECURITY_IPSEC_TUNNEL_VERIFY_SRC_DST_ADDR; // Tunnel mode src/dst verification - should be irrelevant
    ipsec_xform->options.udp_ports_verify = 1; //match udp src/dst ports...y not? likely tunel and irellevant
    ipsec_xform->options.ip_csum_enable = 0; //don't compute something on ipv4 header 
    ipsec_xform->options.l4_csum_enable = 0; //don't compute something on ipv4 payload
    ipsec_xform->options.ip_reassembly_en = 0; //don't try any reassembly here
    ipsec_xform->options.ingress_oop = 0; //don't do any out of place processing
    ipsec_xform->direction = sa_direction; //ingress or egress
    ipsec_xform->proto = RTE_SECURITY_IPSEC_SA_PROTO_ESP;
    ipsec_xform->mode = RTE_SECURITY_IPSEC_SA_MODE_TRANSPORT;
    //lifetime limits of the SA
    ipsec_xform->life.packets_hard_limit = DP_IPSEC_SA_PACKETS_HARD_LIMIT;
    ipsec_xform->life.packets_soft_limit = DP_IPSEC_SA_PACKETS_SOFT_LIMIT;
    ipsec_xform->life.bytes_hard_limit = DP_IPSEC_SA_BYTES_HARD_LIMIT;
    ipsec_xform->life.bytes_soft_limit = DP_IPSEC_SA_BYTES_SOFT_LIMIT;

    ipsec_xform->replay_win_sz = DP_IPSEC_SA_DEFAULT_REPLAY_WINDOW_SIZE_RFC4304;
    ipsec_xform->esn.value = 0; //do I touch that? - yes if I want to influence that it starts with a higher number
    ipsec_xform->udp.dport = 0; //ignored if udp_encap false
    ipsec_xform->udp.sport = 0; //ignored if udp_encap false

    return;

}

void create_sa(uint32_t spi, uint32_t salt, enum rte_security_ipsec_sa_direction sa_direction, 
        uint8_t *key, uint16_t key_len){

    struct rte_ipsec_sa_prm prm = {0};
    struct rte_security_ipsec_xform *ipsec_xform = &prm.ipsec_xform;
    fill_ipsec_xform(ipsec_xform, spi, salt, sa_direction);

    //underlying crypto_xform that will be handled by the cryptodevice
    struct rte_crypto_sym_xform crypto_xform = {0};
    if(sa_direction == RTE_SECURITY_IPSEC_SA_DIR_EGRESS){
        create_aes_config(&crypto_xform, RTE_CRYPTO_AEAD_OP_ENCRYPT, key, key_len);
    }else {
        create_aes_config(&crypto_xform, RTE_CRYPTO_AEAD_OP_DECRYPT, key, key_len);
    }
    prm.crypto_xform = &crypto_xform;

    //What to do with that? It is only available when you import the private sa.h. Could serve as a pointer to userdata otherwise
    prm.userdata = 0;
    
    //flags
    prm.flags = RTE_IPSEC_SAFLAG_SQN_ATOM; //signal that atomic access to sqn will be needed - should it? TODO
    
    //we're running in transport mode, thus fill the transport struct
    prm.trs.proto = IPPROTO_IPV6; //outer protocol should always be the encapsulating IPV6 Protocol

    //create the SA from the config
    int sa_size = rte_ipsec_sa_size(&prm);
    struct rte_ipsec_sa *rte_sa = rte_malloc("rte_ipsec_sa", sa_size, 4); //must be 4 byte aligned for rte_ipsec_sad_add
    uint64_t ret= 0;
    ret = rte_ipsec_sa_init(rte_sa, &prm, sa_size);
    if(ret == EINVAL){
        rte_panic("Could not create sa: EINVAL parameters");
    } else if (ret == ENOSPC){
        rte_panic("Could not create sa: ENOSPC not enough room in buffer");
    }


    //add SA to userdata - at least needed for rte_ipsec_sa_fini()
    struct dp_ipsec_sa *dp_sa = rte_malloc("dp_ipsec_sa", sizeof(struct dp_ipsec_sa), 0);
    dp_sa->rte_sa = rte_sa;
    dp_sa->spi = spi;

    //TODO - create matching ipsec session(s)?
    //TODO - should become a function that creates as many as needed
    //TODO - how many are needed? one fallback and one per possible HW device?

    //needs cryptodev session for cryptodev case 
    struct global_crypto_ctx *global_ctx = (struct global_crypto_ctx *)global_crypto_mz->addr;
    struct rte_mempool *crypto_sym_session_mempool = global_ctx->crypto_sym_sess_mp;
    uint8_t cryptodev_id = global_ctx->cdev_id;
    void *cryptodev_sym_session = rte_cryptodev_sym_session_create(cryptodev_id, &crypto_xform, crypto_sym_session_mempool);
    if (cryptodev_sym_session == NULL) {
        rte_panic("Failed to create crypto-session: %s\n", rte_strerror(rte_errno));
    }
    //TODO - build security session for offloading case

    //TODO - A paradise for yet another mempool? - yes - see security lib docs
    //and we definitely need to free it upon SA deletion
    struct rte_ipsec_session *ipsec_ss = rte_malloc("rte_ipsec_session", sizeof(struct rte_ipsec_session), 0);
    ipsec_ss->sa = rte_sa;
    ipsec_ss->type = RTE_SECURITY_ACTION_TYPE_NONE; //NONE means no offloading, we're doing everything in Sotware - see security lib docs 
    ipsec_ss->crypto.ses = cryptodev_sym_session;
    //y name the device again? maybe because it is just handed to some intemediary as some sort of void* and not handled or inspected?
    ipsec_ss->crypto.dev_id = cryptodev_id;
    //ipsec_ss->pkt_func is filled automatically depending on protocol and destination if not overwritten
    if(rte_ipsec_session_prepare(ipsec_ss) != 0){
        rte_panic("IPSEC Session not properly prepared");
    }
    //store the session in the userdata struct
    dp_sa->ipsec_sessions = ipsec_ss; 

    //create key for entry in SAD
    struct rte_ipsec_sadv6_key dummy_sad_key_v6 = {0};
    dummy_sad_key_v6.spi = spi;
    union rte_ipsec_sad_key dummy_sad_key = {.v6 = dummy_sad_key_v6};

    //add userdata struct with reference to SA and session to SAD
    ret = rte_ipsec_sad_add(global_sad, &dummy_sad_key, RTE_IPSEC_SAD_SPI_ONLY, dp_sa);
    if(ret != 0){
        rte_panic("Could not add sa to sad");
    }

    DPS_LOG_INFO("Succesfully created SA");

}

void * lookup_sa(uint32_t spi, struct global_crypto_ctx *global_ctx){
    void *sas[1]; //array for SAs from SAD
    union rte_ipsec_sad_key keys[1] = {0};
    const union rte_ipsec_sad_key *keys_pointer[1] = {0};
    keys_pointer[0] = &keys[0];
    
    keys[0].v6.spi = spi;
    //keys[0].v6.dip = *((struct rte_ipv6_addr*) dummy_dip);
    //keys[0].v6.sip = *((struct rte_ipv6_addr*) dummy_sip);

    rte_ipsec_sad_lookup(global_ctx->sad, keys_pointer, sas, 1);
    if(sas[0] == NULL){
        rte_panic("Could not get SA from SAD in do_crypto_op");
    }
    return sas[0];
}

void * lookup_sa_in_global_sad(uint32_t spi){
    void *sa = NULL;
    union rte_ipsec_sad_key key = {0};
    const union rte_ipsec_sad_key *keys_pointer[1] = {0};
    keys_pointer[0] = &key;
    key.v6.spi = spi;
    int found_entries = 0;
    found_entries = rte_ipsec_sad_lookup(global_sad, keys_pointer, &sa, 1);
    if(found_entries != 1){
        if(found_entries == -EINVAL){
            printf("Invalid input parameters\n");
        }
        return NULL;
    }
    if(sa != NULL){
        if((((struct dp_ipsec_sa*) sa)->spi) != spi){
            //TODO - this should be error handled
            printf("This is an issue. - Different SAD key type for deletion and creation?\n");
            return NULL;
        }
    }
    return sa;
}

int delete_sa(uint32_t spi){
    int ret = 0;
    void* sa;
    struct dp_ipsec_sa *dp_sa = {0};
    const struct rte_memzone *gmz = rte_memzone_lookup("global_crypto_ctx");
    struct global_crypto_ctx *global_ctx = gmz->addr;
    sa = lookup_sa(spi, global_ctx);
    dp_sa = (struct dp_ipsec_sa*) sa;
    
    union rte_ipsec_sad_key key = {0};
    key.v6.spi = spi;
    
    //keys[0].v6.dip = *((struct rte_ipv6_addr*) dummy_dip);
    //keys[0].v6.sip = *((struct rte_ipv6_addr*) dummy_sip);
    
    //TODO - how do I keep track what sort of key was used for one entry?
    
    //ret = rte_ipsec_sad_del(global_ctx->sad, &keys[0], RTE_IPSEC_SAD_SPI_DIP_SIP);
    //ret = rte_ipsec_sad_del(global_ctx->sad, &keys[0], RTE_IPSEC_SAD_SPI_ONLY);    
    ret = rte_ipsec_sad_del(global_ctx->sad, &key, RTE_IPSEC_SAD_SPI_ONLY);
    if( ret != 0){
        DPS_LOG_WARNING("Could not delete SA from SAD");
    }
    //free ipsec session including symmetric cryptodev session, rte_sa and dp_sa
    rte_cryptodev_sym_session_free(dp_sa->ipsec_sessions->crypto.dev_id, dp_sa->ipsec_sessions->crypto.ses);
    rte_free(dp_sa->ipsec_sessions);
    rte_ipsec_sa_fini(dp_sa->rte_sa);
    rte_free(dp_sa);

    printf("Deleted SA with SPI %d\n", spi);
    
    return ret;
}

void dp_ipsec_init_crypto_device(struct global_crypto_ctx *global_ctx){
    int8_t target_dev_id = -1;
    struct rte_cryptodev_info dev_info;

    if (rte_cryptodev_count() == 0) {
        rte_panic("rte_cryptodev_count is 0\n");
    }

    // try to identify a crypto device with security and symmetric crypto support
    for (uint8_t cdev_id = 0; cdev_id < rte_cryptodev_count(); cdev_id++) {
        rte_cryptodev_info_get(cdev_id, &dev_info);
        //for protocol handling RTE_CRYPTODEV_FF_SYMMETRIC_CRYPTO is needed
        //for pure symmetric crypto ops RTE_CRYPTODEV_FF_SECURITY is needed
        if (dev_info.feature_flags & RTE_CRYPTODEV_FF_SECURITY && dev_info.feature_flags & RTE_CRYPTODEV_FF_SYMMETRIC_CRYPTO) {
            target_dev_id = cdev_id;
            break;
        }
    }

    if (target_dev_id == -1) {
        rte_panic("No cryptodev with rte_security support found!\n");
    }

    //ideally (?) each lcore gets its own queue pair to avoid sharing
    //TODO - if not I'll have to find some way of sharing
    int num_qp = rte_lcore_count();
    if(dev_info.max_nb_queue_pairs < rte_lcore_count()){
        DPS_LOG_WARNING("Less cryptodev queue pairs available then lcores");
        num_qp = dev_info.max_nb_queue_pairs;
    }
    

    // configure crypto device
    struct rte_cryptodev_config cdev_conf = {0};
    cdev_conf.nb_queue_pairs = (uint16_t) num_qp;
    cdev_conf.socket_id = SOCKET_ID_ANY; //needs to be done in a per numa node loop, I guess
    cdev_conf.ff_disable = RTE_CRYPTODEV_FF_ASYMMETRIC_CRYPTO; //no need for asym crypto support atm 

    if (rte_cryptodev_configure(target_dev_id, &cdev_conf) < 0) {
        rte_panic("Failed to configure cryptodev %u\n", target_dev_id);
    }

    // configure queue pairs - will need to be lcore many if all lcores take part in encryption
    struct rte_cryptodev_qp_conf qp_conf[num_qp];
    for(int i=0; i < num_qp; i++){
        qp_conf[i].mp_session = NULL; //mempool is needed for sessionless mode - we don't do that, afaik
        qp_conf[i].nb_descriptors = 128; //128 good baseline? would be number of packets handed to device and back at the same time -> likely better if somewhat larger than burstsize at least
        qp_conf[i].priority = RTE_CRYPTODEV_QP_PRIORITY_LOWEST;
        if (rte_cryptodev_queue_pair_setup(target_dev_id, (uint16_t)i, &qp_conf[i], SOCKET_ID_ANY) < 0) {
            rte_panic("Failed to setup queue pair %d on cryptodev %u\n", i, target_dev_id);
    }
    }

    // start crypto-device
    if (rte_cryptodev_start(target_dev_id) < 0) {
        rte_panic("Failed to start cryptodev %u\n", target_dev_id);
    }

    // this session size suffices as long as we don't use the security lib
    uint32_t sess_sz = rte_cryptodev_sym_get_private_session_size(target_dev_id);
    
    //session pool for single crypto sessions
    //TODO - find meaningful number of elements - will be one sym session per SA
    struct rte_mempool *crypto_sym_sess_mp = rte_cryptodev_sym_session_pool_create(
        "sec_session_pool",  // The unique mempool name. 
        128,   // The number of elements in the mempool
        sess_sz,  // The size of the element. 
        0,  // The number of per-lcore cache elements 
        0,  // The private data size of each session.
        SOCKET_ID_ANY  // The socket_id argument is the socket identifier in the case of NUMA.
    );

    if (crypto_sym_sess_mp == NULL) {
        rte_panic("Failed to create sec_session_pool\n");
    }

    //pool for single crypto operations - i.e. each single packet encryption or decryption
    struct rte_mempool *op_mempool = rte_crypto_op_pool_create(
        "crypto_op_pool",   // pool name 
        RTE_CRYPTO_OP_TYPE_SYMMETRIC,
        DP_MBUF_POOL_SIZE, //equal to mbuf pool - so we should have as many ops available as there can be mbufs // TODO - likely too many
        DP_MEMPOOL_CACHE_SIZE, //take the existing value for the moment
        MAXIMUM_IV_LEN, //room to put IV in operation
        SOCKET_ID_ANY 
    );
    if (op_mempool == NULL) {
        rte_panic("Failed to create crypto_op_pool\n");
    }

    global_ctx->cdev_id = target_dev_id;
    global_ctx->crypto_sym_sess_mp = crypto_sym_sess_mp;
    global_ctx->op_mp = op_mempool;

}


struct rte_hash * create_spd(void){
    struct rte_hash *spd = NULL;

    struct rte_hash_parameters hash_params = {
        .name = "dp_spd_hashtbl",
        .entries = DP_IPSEC_MAX_SPD_IPV6_RULES,
        .reserved = 0, //api says shoud be set to 0
        .key_len = sizeof(struct dp_spd_key), //use the whole thing as key?
        .hash_func = rte_jhash,
        .hash_func_init_val = 0,
        .socket_id = rte_socket_id(),
        .extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY
    };

    spd = rte_hash_create(&hash_params);
    if(spd == NULL){
        rte_panic("Could not create SPD hashtable");
        //TODO - evalualte errno entries
    }

    //create second hashmap as reverse lookup from SPI -> SPD-entry
    struct rte_hash_parameters spi_hash_params = {
        .name = "dp_spi_to_spd_hashtbl",
        .entries = DP_IPSEC_MAX_SPD_IPV6_RULES,
        .reserved = 0, //api says shoud be set to 0
        .key_len = sizeof(uint32_t), //key is SPI
        .hash_func = rte_jhash,
        .hash_func_init_val = 0,
        .socket_id = rte_socket_id(),
        .extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY //not even needed here
    };
    reverse_lookup_spi_to_spd = rte_hash_create(&spi_hash_params);
    if(reverse_lookup_spi_to_spd == NULL){
        rte_panic("Could not create reverse lookup for SPD");
        //TODO - evalualte errno entries
    }
    

    return spd;
}

// TODO - think about concurrency problems when rotating keys 
int add_spd_entry(struct dp_spd* spd, struct dp_spd_key* key, struct dp_spd_entry *entry){
    int32_t idx = 0;
    //check if there is already an entry for this key
    idx = rte_hash_lookup(spd->spd_hashtb, key);
    //if lookup params are broken, we can't help it 
    if(idx == -EINVAL)
        return -EINVAL;
    //if the entry does not yet exist, add the key to obtain the index for the entry
    if(idx == -ENOENT){
        idx = rte_hash_add_key(spd->spd_hashtb, key); //get the index
        if(idx <0 ){ //EINVAL or ENOSPC
            return idx;
        }
    }
    rte_memcpy(&spd->spd_entries[idx], entry, sizeof(struct dp_spd_entry)); //write data to matching index in entry array
    if((rte_hash_add_key_data(spd->spd_hashtb, key, &spd->spd_entries[idx])) != 0){
        rte_panic("Could not add entry to spd_hashtb");
    }
    printf("Added entry succesfully to position %d in global SPD\n", idx);

    //create reverse lookup SPI -> SPD-entry
    int32_t spi2spd_idx = 0;
    struct spi_to_spd_key spi2spd_key = {.spi = entry->spi};
    spi2spd_idx = rte_hash_add_key_data(reverse_lookup_spi_to_spd, &spi2spd_key, &spd->spd_entries[idx]);
    if(spi2spd_idx < 0){
        // TODO - this makes the return value ambigous - find other/better error handling
        return spi2spd_idx;
    }
    printf("Added entry succesfully to position %d in reverse lookup for SPI 2 SPD \n", spi2spd_idx);
    return idx;
}

int add_global_spd_entry(struct dp_spd_key* key, struct dp_spd_entry *entry){
    return add_spd_entry(&global_spd, key, entry);
}

struct dp_spd_entry* lookup_spd_entry(struct dp_spd* spd, struct dp_spd_key* key){
    struct dp_spd_entry *ret = NULL;
    void * data;
    int idx = 0;
    idx = rte_hash_lookup_data(spd->spd_hashtb, key, &data);
    if(idx<0){
        if(idx == -ENOENT){
            rte_errno = -ENOENT;
            printf("No entry found\n");
        }else if (idx == -EINVAL) {
            rte_errno = -EINVAL;
        }
        return NULL;
    }else {
        ret = (struct dp_spd_entry *) data;
    }

    return ret;
}

struct dp_spd_entry* lookup_global_spd_entry(struct dp_spd_key* key){
    return lookup_spd_entry(&global_spd, key);
}


int check_spi_in_use(uint32_t spi){
    int32_t idx = 0;
    struct spi_to_spd_key key = {.spi = spi};
    struct dp_spd_entry *entry = NULL;
    idx = rte_hash_lookup_data(reverse_lookup_spi_to_spd, &key, (void*) &entry);
    if(idx == -EINVAL || idx == -ENOENT)
        return idx;
    //if an entry for this SPI exists it points to an SPD entry
    //if that entry currently has this SPI connected to its action, it is in use
    if(entry->spi == spi){
            return -EBUSY; //TODO - define own error code
    }
    //if the associated entry contains another SPI the requested one is not in use
    return DP_OK;
}

int delete_reverse_lookup_spi_to_spd(uint32_t spi){
    struct spi_to_spd_key key = {.spi = spi};
    int32_t idx = 0;
    idx = rte_hash_lookup(reverse_lookup_spi_to_spd, &key);
    if(idx == -EINVAL || idx == -ENOENT)
        return idx;
    rte_hash_del_key(reverse_lookup_spi_to_spd, &key);    
    return DP_OK;
}

void print_spd_key_info(struct dp_spd_key * key){
    printf("VNI: %d\n", key->vni);
    printf("Destination IP: "DP_IPV6_PRINT_FMT"\n", DP_IPV6_PRINT_BYTES(key->dst.a));
    printf("Source IP: "DP_IPV6_PRINT_FMT"\n", DP_IPV6_PRINT_BYTES(key->src.a));
}

void dp_ipsec_initalize_dbs(struct global_crypto_ctx *global_ctx){
    //create SA Database
    global_ctx->sad = create_sad();
    if(global_ctx->sad == NULL){
        rte_panic("Failed to create Security Association Database\n");
    }

    //create rte_hash based SPD
    dp_spd_hashtb = create_spd();
    global_spd.spd_hashtb = dp_spd_hashtb;
    global_spd.spd_entries = dp_spd_entries;
    global_ctx->spd = &global_spd;
}

void dp_list_sas(void){
    struct dp_spd_key *key = NULL;
    struct dp_spd_entry *entry = NULL;
    uint32_t next_ptr = 0;
    while(rte_hash_iterate(dp_spd_hashtb, (void*) &key, (void*) &entry, &next_ptr) != -ENOENT){
        print_spd_key_info(key);
        printf("SPI: %d\n", entry->spi);
    }
    return;
}