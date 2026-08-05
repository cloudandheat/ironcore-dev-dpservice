#include "nodes/crypto_node.h"

#include <asm-generic/errno-base.h>
#include <endian.h>
#include <netinet/ip6.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_errno.h>
#include <rte_esp.h>
#include <rte_ether.h>
#include <rte_ip6.h>
#include <rte_lcore.h>
#include <rte_mbuf_core.h>
#include <rte_memcpy.h>
#include <stdio.h>
#include <rte_crypto.h>
#include <rte_crypto_sym.h>
#include <rte_debug.h>
#include <rte_graph_worker.h>
#include <rte_ipsec_sad.h>
#include <rte_mbuf.h>
#include <rte_memory.h>
#include <rte_malloc.h>
#include <rte_security.h>
#include <stdint.h>

#include "nodes/common_node.h"
#include "rte_hexdump.h"
#include "dp_ipsec.h"


uint16_t
do_crypto_op(struct rte_node *node, 
             struct rte_mbuf *m,
             struct rte_ipsec_session *iss)
{
    struct crypto_node_ctx *ctx = (struct crypto_node_ctx *)node->ctx;
    struct rte_crypto_op *op;

    // allocate crypto-operations from the pool
    op = rte_crypto_op_alloc( ctx->csc->global_ctx->op_mp, RTE_CRYPTO_OP_TYPE_SYMMETRIC);
    if(op == NULL) {
        return 1;
    }

    //rte_hexdump(stdout, "Packet Dump before anything: ", rte_pktmbuf_mtod(m, void *), m->pkt_len);
    
    //rte_ipsec_pkt_crypto_prepare expects l2_len and l3_len to be set
    //ipip_encap sets the outer values because it encaps but sets at least inner l2 to 0
    // As we're selling our encaped package as a plain package to the IPSec Library we have to set the (inner) l2 and l3 lens
    // [ ethr_hdr ][ipv6_hdr][inner_pkt] --> [ ethr_hdr ][ipv6_hdr][inner_pkt]
    // <-out_l2--> <-out_l3-> <l2, l3>   -->  <-l2_len->  <-l3_len-> <...>

    //store original lengths of l2 and l3 to restore them later
    struct{
        uint64_t org_l2_len:RTE_MBUF_L2_LEN_BITS;
        uint64_t org_l3_len:RTE_MBUF_L3_LEN_BITS;    
    } org_lens = {m->l2_len, m->l3_len};

    m->l2_len = m->outer_l2_len;
    m->l3_len = m->outer_l3_len;

    /*
    //printf("pkt_len: %d \n \
    //        outer m2_len: %d \n \
    //        outer m3_len: %d \n \
    //        inner m2_len: %d \n \
    //        inner m3_len: %d \n", \
    //        m->pkt_len, m->outer_l2_len, m->outer_l3_len, m->l2_len, m->l3_len);
    */

    // IPsec preparation of operation
    // see: https://doc.dpdk.org/guides/prog_guide/ipsec_lib.html
    int ret = 0;
    ret = rte_ipsec_pkt_crypto_prepare((struct rte_ipsec_session *)iss, &m, &op, 1);
    //DPS_LOG_INFO("AFTER rte_ipsec_pkt_crypto_prepare");
    if(ret != 1){
        rte_panic("rte_ipsec_pkt_crypto_prepare unsuccessful");
    }

    //rte_hexdump(stdout, "Packet Dump after prepare: ", rte_pktmbuf_mtod(m, void *), m->pkt_len); //pktlen grew here due to prepare

    int qp_id = rte_lcore_id();
    // enqueue packet for encryption
    if(rte_cryptodev_enqueue_burst(ctx->csc->global_ctx->cdev_id, (uint16_t) qp_id, &op, 1) != 1) {
        rte_crypto_op_free(op);
        return 1;
    }

    // dequeue packet immediately
    if(rte_cryptodev_dequeue_burst(ctx->csc->global_ctx->cdev_id, (uint16_t) qp_id, &op, 1) == 1) {
    // m got encrypted by cryptodevice
        if(op->status == RTE_CRYPTO_OP_STATUS_AUTH_FAILED){
            DPS_LOG_INFO("OP_STATUS_AUTH_FAILED after dequeue");
        }
        
        if(op->status != RTE_CRYPTO_OP_STATUS_SUCCESS){
            rte_crypto_op_free(op);
            rte_panic("Crypto operation was not successful");    
        }
        rte_crypto_op_free(op);
    }

    //rte_hexdump(stdout, "Packet Dump after enqueue/dequeue: ", rte_pktmbuf_mtod(m, void *), m->pkt_len);

    if(rte_ipsec_pkt_process(iss, &m, 1) !=1){
        printf("errno is: %d and written is: %s",rte_errno,rte_strerror(rte_errno));
        rte_panic("rte_ipsec_pkt_process not sucessful");
    }
    //rte_hexdump(stdout, "Packet Dump after process: ", rte_pktmbuf_mtod(m, void *), m->pkt_len);

    //restore pckg lens - not certain if necessary but we changed it and may as well restore original state if tx or decap needs it set
    m->l2_len = org_lens.org_l2_len;
    m->l3_len = org_lens.org_l3_len;

    // see: https://doc.dpdk.org/guides/prog_guide/ipsec_lib.html
    // rte_ipsec_pkt_crypto_group(...); //figure out what this does an when we need it
    return 0;
}
