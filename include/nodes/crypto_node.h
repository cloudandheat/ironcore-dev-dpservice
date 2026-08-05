#ifndef __INCLUDE_CRYPTO_NODE_H__
#define __INCLUDE_CRYPTO_NODE_H__

#include <stdint.h>

#include <rte_graph.h>
#include <rte_security.h>
#include <rte_mempool.h>
#include <rte_cryptodev.h>
#include <rte_crypto.h>
#include <rte_graph_worker.h>
//ipsec headers
#include <rte_ipsec.h>
#include <rte_ipsec_sad.h>
#include <rte_ipsec_sa.h>
#include "dp_ipsec.h"


#ifdef __cplusplus
extern "C" {
#endif

#define IV_OFFSET (sizeof(struct rte_crypto_op) + sizeof(struct rte_crypto_sym_op)) //priv space for IV is behid operation objects
#define MAXIMUM_IV_LEN 16
#define DIGEST_SIZE 16

#define MAX_SAD_ENTRIES_SPI_ONLY 100
#define MAX_SAD_ENTRIES_SPI_DIP 100
#define MAX_SAD_ENTRIES_SPI_DIP_SIP 100

struct crypto_node_ctx{
    struct crypto_session_ctx *csc;
};

static_assert(sizeof(struct crypto_node_ctx) <= RTE_NODE_CTX_SZ,
			  "Crypto node context will not fit into the node");

struct crypto_session_ctx {
    struct global_crypto_ctx *global_ctx;
    //void *sec_session; //what do I do with that? - nothing yet and nothing until we use inline stuff?
};


void create_crypto_session(struct rte_security_session_conf *sess_conf,
                           enum rte_crypto_aead_operation crypto_operation);

void prepare_crypto_op(struct rte_node *node, 
                    struct rte_mbuf *m, 
                    struct rte_crypto_op *op,
                    struct crypto_node_ctx *ctx);

void create_dummy_sa(struct global_crypto_ctx *global_ctx, enum rte_security_ipsec_sa_direction sa_dir);

uint16_t dequeue_node_process(struct rte_graph *graph,
                              struct rte_node *node,
                              __rte_unused void **objs,
                              __rte_unused uint16_t nb_objs);

uint16_t do_crypto_op(struct rte_node *node, 
                      struct rte_mbuf *m,
                      struct rte_ipsec_session *ipsec_session);

int ipsec_encrypt_node_append_pf_tx(uint16_t port_id, const char *tx_node_name);
int ipsec_decrypt_node_append_pf_tx(uint16_t port_id, const char *tx_node_name);

#ifdef __cplusplus
}
#endif
#endif
