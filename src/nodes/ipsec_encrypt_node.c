#include <generic/rte_byteorder.h>
#include <rte_common.h>
#include <rte_debug.h>
#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_hash.h>
#include <rte_ip6.h>
#include <rte_ipsec.h>
#include <rte_ipsec_sad.h>
#include <rte_mbuf.h>
#include <rte_security.h>
#include <rte_cryptodev.h>

#include "dp_error.h"
#include "nodes/crypto_node.h"
#include "nodes/common_node.h"

#include <rte_malloc.h>
#include <string.h>
#include "dp_ipsec.h"
#include "dp_conf.h"
#include "dp_mbuf_dyn.h"

DP_NODE_REGISTER(IPSEC_ENCRYPT, ipsec_encrypt, DP_NODE_DEFAULT_NEXT_ONLY);
static uint16_t next_tx_index[DP_MAX_PORTS];

int ipsec_encrypt_node_append_pf_tx(uint16_t port_id, const char *tx_node_name)
{
	return dp_node_append_pf_tx(DP_NODE_GET_SELF(ipsec_encrypt), next_tx_index, port_id, tx_node_name);
}

static int
ipsec_encrypt_node_init(__rte_unused const struct rte_graph *graph,
                        struct rte_node *node)
{
    if(dp_conf_is_ipsec_ipv6_underlay_enabled() == false){
        return DP_OK;
    }
    append_to_file("ipsec_encrypt_node_init");
    struct crypto_node_ctx *ctx = (struct crypto_node_ctx *)node->ctx;

    //obtain memory for session_context
    const struct rte_memzone *csc_mz;
	csc_mz = rte_memzone_reserve("crypto_session_ctx", 
	                         sizeof(struct crypto_session_ctx), 
	                         rte_socket_id(), 
	                         0);
	if (csc_mz == NULL) {
		rte_panic("Failed to reserve crypto_session_ctx memory\n");
	}
    
    ctx->csc = (struct crypto_session_ctx*) csc_mz->addr;

    // get global crypto context and attach it to the local context
    const struct rte_memzone *gloabl_crypto_mz = rte_memzone_lookup("global_crypto_ctx");
    if (gloabl_crypto_mz == NULL) {
        rte_panic("Failed to get global memory\n");
    }
    ctx->csc->global_ctx = (struct global_crypto_ctx *)gloabl_crypto_mz->addr;

    return 0;
}

static __rte_always_inline rte_edge_t 
get_next_index(struct rte_node *node, struct rte_mbuf *m)
{   
    struct dp_flow *df = dp_get_flow_ptr(m);
    if(dp_conf_is_ipsec_ipv6_underlay_enabled() == false){        
        return next_tx_index[df->nxt_hop];
    }
    DPS_LOG_INFO("ipsec_encrypt: processing");

    struct crypto_node_ctx *ctx = (struct crypto_node_ctx *)node->ctx;
    
    //TODO - that should be "the truth" about where packets go and come from - in case writing it to the df in encap is not good
    //const union dp_ipv6 *hdr_src = dp_get_src_ipv6(dp_get_ipv6_hdr(m));
    //const union dp_ipv6 *hdr_dst = dp_get_dst_ipv6(dp_get_ipv6_hdr(m));
    
    //get the SPI from SPD
    struct dp_spd_key spd_key = { .src.a = {0}, .dst.a = {0}, .vni = df->tun_info.dst_vni};
    struct dp_spd_entry *entry = NULL;
    dp_ipv6_to_rte(&df->tun_info.ul_dst_addr6, &spd_key.dst);
    
    entry = lookup_spd_entry(ctx->csc->global_ctx->spd, &spd_key);
    if(entry == NULL){
        if(rte_errno == -ENOENT){
            DPS_LOG_WARNING("No spd entry found - Bypassing");
            return next_tx_index[df->nxt_hop];
        }else{
            //other error - drop
            return IPSEC_ENCRYPT_NEXT_DROP;
        }
    }
    if(entry->action != DP_IPSEC_SPD_ACTION_PROTECT){
        //this would be the valid version
        //return (entry->action == DP_IPSEC_SPD_ACTION_BYPASS) ? next_tx_index[df->nxt_hop] : IPSEC_ENCRYPT_NEXT_DROP;
        //but till there is a way to create a bypass we just bypass everything
        return next_tx_index[df->nxt_hop];
    }

    uint32_t spi = entry->spi;
    void* sa = lookup_sa_in_global_sad(spi);
    if(sa == NULL){
        rte_panic("Could not get SA from SAD");
    }

    //get session for SA
    struct rte_ipsec_session *iss = ((struct dp_ipsec_sa*) sa)->ipsec_sessions;
    
    do_crypto_op(node, m, iss);

    DPS_LOG_INFO("encrypt_node handing message to tx_node");
    return next_tx_index[df->nxt_hop];

}

static uint16_t
ipsec_encrypt_node_process(struct rte_graph *graph,
                           struct rte_node *node,
                           void **objs,
                           uint16_t nb_objs)
{
    dp_foreach_graph_packet(graph, node, objs, nb_objs, DP_GRAPH_NO_SPECULATED_NODE, get_next_index);
    //dp_foreach_graph_packet(graph, node, objs, nb_objs, IPSEC_ENCRYPT_NEXT_IPIP_DECRYPT, get_next_index);
	return nb_objs;

    // Offloading case (theoretically, because never tested; maybe)
    //
    // struct crypto_ctx *ctx = (struct crypto_ctx *)node->ctx;
    // struct rte_mbuf **mbufs = (struct rte_mbuf **)objs;
    // uint16_t i;

    // for (i = 0; i < nb_objs; i++) {
    //     struct rte_mbuf *m = mbufs[i];

    //     // for offloading to the network-card
    //     int ret = rte_security_set_pkt_metadata(ctx->sec_ctx, ctx->sec_session, m, NULL);
    //     if (likely(ret == 0)) {
    //         // set flag, so the network-card knows it cas to be encrypted
    //         m->ol_flags |= RTE_MBUF_F_TX_SEC_OFFLOAD;
    //     } else {
    //         // error-case, droped here
    //         rte_pktmbuf_free(m);
    //     }
    // }

    // // move packet to next node
    // rte_node_next_stream_move(graph, node, 0);

    // return nb_objs;
}

// cleanup, but the DP_NODE_REGISTER doesn't seems to register a fini-function-call
// static void
// ipsec_encrypt_node_fini(__rte_unused const struct rte_graph *graph, struct rte_node *node)
// {
//     struct crypto_ctx *ctx = (struct crypto_ctx *)node->ctx;

//     if (ctx->sec_session && ctx->sec_ctx) {
//         rte_security_session_destroy(ctx->sec_ctx, ctx->sec_session);
//         ctx->sec_session = NULL;
//     }
// }
