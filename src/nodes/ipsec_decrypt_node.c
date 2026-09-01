#include <netinet/in.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_ether.h>
#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_ip6.h>
#include <rte_mbuf.h>
#include <rte_security.h>
#include <rte_cryptodev.h>

#include "dp_error.h"
#include "nodes/crypto_node.h"
#include "nodes/common_node.h"
#include "rte_malloc.h"
#include "dp_ipsec.h"


#define NEXT_NODES(NEXT) \
	NEXT(IPSEC_DECRYPT_NEXT_IPIP_DECAP, "ipip_decap")

DP_NODE_REGISTER(IPSEC_DECRYPT, ipsec_decrypt, NEXT_NODES);



//DP_NODE_REGISTER(IPSEC_DECRYPT, ipsec_decrypt, DP_NODE_DEFAULT_NEXT_ONLY);
//
//static uint16_t next_tx_index[DP_MAX_PORTS];
//
//int ipsec_decrypt_node_append_pf_tx(uint16_t port_id, const char *tx_node_name){
//    append_to_file("ipsec_decrypt_node_append_pf_tx");
//	return dp_node_append_pf_tx(DP_NODE_GET_SELF(ipsec_decrypt), next_tx_index, port_id, tx_node_name);
//};

// api docu of crypto_dev-lib: https://doc.dpdk.org/api/rte__cryptodev_8h.html
// api docu of crypto-lib: https://doc.dpdk.org/api/rte__crypto_8h.html
static int
ipsec_decrypt_node_init(__rte_unused const struct rte_graph *graph,
                        struct rte_node *node)
{
    if(dp_conf_is_ipsec_ipv6_underlay_enabled() == false){
        return DP_OK;
    }
     struct crypto_node_ctx *ctx = (struct crypto_node_ctx *)node->ctx;

    //obtain memory for session_context
    const struct rte_memzone *csc_mz;
	csc_mz = rte_memzone_reserve("decrypt_crypto_session_ctx",
	                         sizeof(struct crypto_session_ctx), 
	                         rte_socket_id(),
	                         0);
	if (csc_mz == NULL) {
		rte_panic("Failed to reserve crypto_session_ctx memory\n");
	}
    
    ctx->csc = (struct crypto_session_ctx*) csc_mz->addr;

    // get global crypto context and attach it to the local context
    const struct rte_memzone *mz = rte_memzone_lookup("global_crypto_ctx");
    if (mz == NULL) {
        rte_panic("Failed to get global memory\n");
    }
    ctx->csc->global_ctx = (struct global_crypto_ctx *)mz->addr;

    append_to_file("ipsec_decrypt: init done");
    return 0;
}

static __rte_always_inline rte_edge_t 
get_next_index(struct rte_node *node, struct rte_mbuf *m)
{
    if(dp_conf_is_ipsec_ipv6_underlay_enabled() == false){
        return IPSEC_DECRYPT_NEXT_IPIP_DECAP;
    }
    DPS_LOG_INFO("ipsec_decrypt: processing");

    struct crypto_node_ctx *ctx = (struct crypto_node_ctx *)node->ctx;

    //get SPI from mbuf
    //TODO - this lookup should be somewhat more thorough, i.e. there might be ipv6 extension headers
    struct rte_ipv6_hdr *ipv6_hdr = dp_get_ipv6_hdr(m);
    if(ipv6_hdr->proto != IPPROTO_ESP){
        //assume that this package has no ESP header then
        DPS_LOG_INFO("No ESP Header, decap directly");
        return IPSEC_DECRYPT_NEXT_IPIP_DECAP;
    }
    struct rte_esp_hdr* esp_hdr = rte_pktmbuf_mtod_offset(m, struct rte_esp_hdr*, sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv6_hdr));
    rte_be32_t spi = 0;
    spi = esp_hdr->spi;

    //get SA using SPI
    void *sas[1]; //content of SAD is whatever we put there -> void* 
    union rte_ipsec_sad_key keys[1] = {0};
    const union rte_ipsec_sad_key *keys_pointer[1] = {0};
    keys_pointer[0] = &keys[0];
    
    keys[0].v6.spi = be32toh(spi);
    //printf("read sip from packet: %d \n", rte_be_to_cpu_32(spi));
    printf("read sip from packet: %d \n", be32toh(spi));
    //keys[0].v6.spi = dummy_sa_spi_out; //just use the dummy instead
    //keys[0].v6.dip = *((struct rte_ipv6_addr*) dummy_sip);
    //keys[0].v6.sip = *((struct rte_ipv6_addr*) dummy_dip);
    
    int ret = rte_ipsec_sad_lookup(ctx->csc->global_ctx->sad, keys_pointer, sas, 1);
    if(ret != 1){
        if(ret == -EINVAL){
            rte_panic("invalid arguments to rte_ipsec_sad_lookup");
        }
        printf("sad entried found: %d\n", ret);
        rte_panic("rte_ipsec_sad_lookup failed");
    }
    if(sas[0] == NULL){
        rte_panic("Could not get SA from SAD");
    }

    struct rte_ipsec_session * iss = ((struct dp_ipsec_sa*) sas[0])->ipsec_sessions;

    //set the outer layer values as expected for do_crypto_op
    //TODO - might as well set inner lens directly
    //TODO - should this be checked? Who sets those values usually?
    m->outer_l2_len = sizeof(struct rte_ether_hdr);
    m->outer_l3_len = sizeof(struct rte_ipv6_hdr);

    do_crypto_op(node, m, iss);

    //we now have a decrypted packet
    //reset lens
    m->outer_l2_len = 0;
    m->outer_l3_len = 0;
    struct dp_flow *df = dp_get_flow_ptr(m);
    //decrypting the esp portion revealed the original next protocol in the ipv6 header
    struct rte_ipv6_hdr *ip6_hdr = rte_pktmbuf_mtod_offset(m, struct rte_ipv6_hdr *, sizeof(struct rte_ether_hdr));
    if(ip6_hdr->proto == IPPROTO_IPIP){ //if IPv4 is encapped
        df->tun_info.proto_id = IPPROTO_IPIP;   //we note that in the tunnel info
        df->l3_type = RTE_ETHER_TYPE_IPV4;      //and this feels wrong because nothing is decapped yet
        //df->l3_payload_length = ip6_hdr->payload_len; //TODO - necessary?
    }
    //struct dp_port *port;
    //port = dp_get_in_port(m);
    //printf("VNI of incoming port: %d \n\n", port->iface.vni);
    //printf("Destination VNI of packet: %d \n", dp_get_flow_ptr(m)->tun_info.dst_vni);
    

    return IPSEC_DECRYPT_NEXT_IPIP_DECAP;

    //append_to_file("decrypt_node handing message to tx_node");
    //struct dp_flow *df = dp_get_flow_ptr(m);
    //return next_tx_index[df->nxt_hop];

}

static uint16_t
ipsec_decrypt_node_process(struct rte_graph *graph,
                           struct rte_node *node,
                           void **objs,
                           uint16_t nb_objs)
{
    dp_foreach_graph_packet(graph, node, objs, nb_objs, IPSEC_DECRYPT_NEXT_IPIP_DECAP, get_next_index);
    //dp_foreach_graph_packet(graph, node, objs, nb_objs, DP_GRAPH_NO_SPECULATED_NODE, get_next_index);
	return nb_objs;
}

// static void
// crypto_dec_enq_fini(__rte_unused const struct rte_graph *graph, struct rte_node *node)
// {
//     struct crypto_ctx *ctx = (struct crypto_ctx *)node->ctx;
//     if (ctx->sec_session && ctx->sec_ctx) {
//         rte_security_session_destroy(ctx->sec_ctx, ctx->sec_session);
//         ctx->sec_session = NULL;
//     }
// }
