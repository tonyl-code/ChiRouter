/*
 *  chirouter - A simple, testable IP router
 *
 *  This module contains the actual functionality of the router.
 *  When a router receives an Ethernet frame, it is handled by
 *  the chirouter_process_ethernet_frame() function.
 *
 */

/*
 * This project is based on the Simple Router assignment included in the
 * Mininet project (https://github.com/mininet/mininet/wiki/Simple-Router) which,
 * in turn, is based on a programming assignment developed at Stanford
 * (http://www.scs.stanford.edu/09au-cs144/lab/router.html)
 *
 * While most of the code for chirouter has been written from scratch, some
 * of the original Stanford code is still present in some places and, whenever
 * possible, we have tried to provide the exact attribution for such code.
 * Any omissions are not intentional and will be gladly corrected if
 * you contact us at borja@cs.uchicago.edu
 */

/*
 *  Copyright (c) 2016-2018, The University of Chicago
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions are met:
 *
 *  - Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 *  - Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 *  - Neither the name of The University of Chicago nor the names of its
 *    contributors may be used to endorse or promote products derived from this
 *    software without specific prior written permission.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 *  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 *  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 *  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 *  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *  POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include <stdio.h>
#include <assert.h>

#include <string.h>
#include <stdlib.h>

#include "chirouter.h"
#include "arp.h"
#include "utils.h"
#include "utlist.h"


/* Notes: Maybe move returns to help functions and update return to reflect 
 *        whether send fails (-1, 1, etc) */


/*
* send_arp_reply - constructs a frame containing ARP reply and sends it
*
* ctx: Router context
*
* frame: The original ARP request frame
*
* returns: Nothing
*/
void send_arp_reply(chirouter_ctx_t *ctx, ethernet_frame_t *frame) {
    ethhdr_t* ether_hdr = (ethhdr_t*) frame->raw;
    arp_packet_t* arp = (arp_packet_t*) (frame->raw + sizeof(ethhdr_t));
    // iphdr_t* ip_hdr = (iphdr_t*) (frame->raw + sizeof(ethhdr_t));
    chirouter_interface_t* iface = frame->in_interface;

    int reply_len = sizeof(ethhdr_t) + sizeof(iphdr_t) + sizeof(arp_packet_t);

    uint8_t* reply = (uint8_t*) malloc (sizeof(uint8_t) * reply_len);
    memset(reply, 0, reply_len);

    ethhdr_t* reply_ether_hdr = (ethhdr_t*) reply;
    // iphdr_t* reply_ip_hdr = (iphdr_t*) (reply + sizeof(ethhdr_t));
    arp_packet_t* reply_arp = (arp_packet_t*) (reply + sizeof(ethhdr_t));
    
    /* Set values in all the headers */
    memcpy(reply_ether_hdr->dst, ether_hdr->src, ETHER_ADDR_LEN);
    memcpy(reply_ether_hdr->src, iface->mac, ETHER_ADDR_LEN);
    reply_ether_hdr->type = htons(ETHERTYPE_ARP);

    reply_arp->hrd = htons(ARP_HRD_ETHERNET);
    reply_arp->pro = htons(ETHERTYPE_IP);
    reply_arp->hln = ETHER_ADDR_LEN;
    reply_arp->pln = IPV4_ADDR_LEN;
    reply_arp->op = htons(ARP_OP_REPLY);
    memcpy(reply_arp->sha, frame->in_interface->mac, ETHER_ADDR_LEN);
    reply_arp->spa = arp->tpa;
    memcpy(reply_arp->tha, arp->sha, ETHER_ADDR_LEN);
    reply_arp->tpa = arp->spa;


    chirouter_send_frame(ctx, frame->in_interface, reply, reply_len);

    struct in_addr* sender_in = (struct in_addr*) malloc(sizeof(struct in_addr));
    sender_in->s_addr = arp->spa;

    chirouter_arp_cache_add(ctx, sender_in, arp->sha);

    chirouter_arpcache_entry_t* entry = chirouter_arp_cache_lookup(ctx, sender_in);
    chilog(DEBUG, "New entry, MAC=%d, IP=%d",entry->mac, entry->ip.s_addr);

    chilog(DEBUG, "Sending ARP response");

    chilog_arp(DEBUG, reply_arp, LOG_OUTBOUND);
    //chilog_ip(DEBUG, "Sending ARP response", LOG_OUTBOUND);
    //chilog_icmp(DEBUG, reply_ether_hdr, LOG_OUTBOUND);
}


/*
* send_echo_reply - constructs a frame containing ARP reply and sends it
*
* ctx: Router context
*
* frame: The original ICMP request frame
*
* returns: Nothing
*/
void send_echo_reply(chirouter_ctx_t *ctx, ethernet_frame_t *frame) {
    chilog(DEBUG, "SENDING ICMP_ECHO REPLY");

    ethhdr_t* ether_hdr = (ethhdr_t*) frame->raw;
    iphdr_t* ip_hdr = (iphdr_t*) (frame->raw + sizeof(ethhdr_t));

    icmp_packet_t* icmp = (icmp_packet_t*) (frame->raw + sizeof(ethhdr_t) + sizeof(iphdr_t));
    chirouter_interface_t* iface = frame->in_interface;

    /* Get actual payload size */
    uint32_t payload_size = frame->length - sizeof(ethhdr_t) - sizeof(iphdr_t) - 8;
    chilog(DEBUG, "Payload_size= %d", payload_size);
    chilog(DEBUG, "Frame->length= %d", frame->length);

    int reply_len = sizeof(ethhdr_t) + sizeof(iphdr_t) + payload_size + 8;

    chilog(DEBUG, "reply_len= %d", reply_len);

    uint8_t* reply = (uint8_t*) malloc (sizeof(uint8_t) * reply_len);
    memset(reply, 0, reply_len);

    ethhdr_t* reply_ether_hdr = (ethhdr_t*) reply;
    iphdr_t* reply_ip_hdr = (iphdr_t*) (reply + sizeof(ethhdr_t));
    icmp_packet_t* reply_icmp = (icmp_packet_t*) (reply + sizeof(ethhdr_t) + sizeof(iphdr_t));

    /* Construct reply ETH_HDR */
    memcpy(reply_ether_hdr->dst, ether_hdr->src, ETHER_ADDR_LEN);
    memcpy(reply_ether_hdr->src, iface->mac, ETHER_ADDR_LEN);
    reply_ether_hdr->type = htons(ETHERTYPE_IP);

    /* Construct reply IP_HDR */
    reply_ip_hdr->ihl = 5;
    reply_ip_hdr->version = 4;
    reply_ip_hdr->tos = 0; // What is this
    reply_ip_hdr->len = ip_hdr->len; // ip header + payload
    reply_ip_hdr->ttl = 64;
    reply_ip_hdr->id = ip_hdr->id;
    reply_ip_hdr->off = 0; 
    reply_ip_hdr->proto = IPPROTO_ICMP;
    reply_ip_hdr->src = ip_hdr->dst;
    reply_ip_hdr->dst = ip_hdr->src;

    /* Compute checksum last! */
    reply_ip_hdr->cksum = 0;
    reply_ip_hdr->cksum = cksum(reply_ip_hdr, sizeof(iphdr_t));
    

    chilog_ip(DEBUG, reply_ip_hdr, LOG_OUTBOUND);
    chilog(DEBUG, "IP ihl: %d, ver: %d", reply_ip_hdr->ihl, reply_ip_hdr->version);
    chilog(DEBUG, "ip_hdr->len = %d", sizeof(iphdr_t));

    /* Construct reply ICMP packet */
    reply_icmp->type = ICMPTYPE_ECHO_REPLY;
    reply_icmp->code = 0;
    reply_icmp->echo.identifier = icmp->echo.identifier;
    memcpy(reply_icmp->echo.payload, icmp->echo.payload, payload_size);
    reply_icmp->echo.seq_num = icmp->echo.seq_num;
    reply_icmp->chksum = 0;
    reply_icmp->chksum = cksum(reply_icmp, 8 + payload_size);

    chilog_icmp(DEBUG, reply_icmp, LOG_OUTBOUND);

    chirouter_send_frame(ctx, frame->in_interface, reply, reply_len);
}


/*
* send_arp_request - constructs a frame containing ARP request and sends it to host
*
* ctx: Router context
*
* frame: The original ICMP request frame
*
* returns: Nothing
*/
void send_arp_request(chirouter_ctx_t *ctx, ethernet_frame_t *frame, chirouter_interface_t* send_face) {
    ethhdr_t* ether_hdr = (ethhdr_t*) frame->raw;
    // arp_packet_t* arp = (arp_packet_t*) (frame->raw + sizeof(ethhdr_t));
    iphdr_t* ip_hdr = (iphdr_t*) (frame->raw + sizeof(ethhdr_t));
    chirouter_interface_t* iface = frame->in_interface;

    int reply_len = sizeof(ethhdr_t) + sizeof(iphdr_t) + sizeof(arp_packet_t);

    uint8_t* reply = (uint8_t*) malloc (sizeof(uint8_t) * reply_len);
    memset(reply, 0, reply_len);

    ethhdr_t* reply_ether_hdr = (ethhdr_t*) reply;
    // iphdr_t* reply_ip_hdr = (iphdr_t*) (reply + sizeof(ethhdr_t));
    arp_packet_t* reply_arp = (arp_packet_t*) (reply + sizeof(ethhdr_t));
    
    /* Set values in all the headers */
    memset(reply_ether_hdr->dst, 0xFF, ETHER_ADDR_LEN);
    memcpy(reply_ether_hdr->src, send_face->mac, ETHER_ADDR_LEN);
    reply_ether_hdr->type = htons(ETHERTYPE_ARP);

    reply_arp->hrd = htons(ARP_HRD_ETHERNET);
    reply_arp->pro = htons(ETHERTYPE_IP);
    reply_arp->hln = ETHER_ADDR_LEN;
    reply_arp->pln = IPV4_ADDR_LEN;
    reply_arp->op = htons(ARP_OP_REQUEST);
    memcpy(reply_arp->sha, send_face->mac, ETHER_ADDR_LEN);
    reply_arp->spa = send_face->ip.s_addr;
    memset(reply_arp->tha, 0xFF, ETHER_ADDR_LEN);
    reply_arp->tpa = ip_hdr->dst;


    chirouter_send_frame(ctx, send_face, reply, reply_len);

    // struct in_addr* sender_in = (struct in_addr*) malloc(sizeof(struct in_addr));
    // sender_in->s_addr = arp->spa;

    // chirouter_arp_cache_add(ctx, sender_in, arp->sha);

    // chirouter_arpcache_entry_t* entry = chirouter_arp_cache_lookup(ctx, sender_in);
    // chilog(DEBUG, "New entry, MAC=%d, IP=%d",entry->mac, entry->ip.s_addr);

    chilog(DEBUG, "Sending ARP request");

    chilog_arp(DEBUG, reply_arp, LOG_OUTBOUND);
    //chilog_ip(DEBUG, "Sending ARP response", LOG_OUTBOUND);
    //chilog_icmp(DEBUG, reply_ether_hdr, LOG_OUTBOUND);
}




/*
* send_ICMP_host_error - constructs a frame containing ICMP host 
*   unreachable message and sends it host.
*
* ctx: Router context
*
* frame: The original ICMP request frame
*
* returns: Nothing
*/
void send_ICMP_error(chirouter_ctx_t *ctx, ethernet_frame_t *frame, uint8_t type, uint8_t code) {
    chilog(DEBUG, "SENDING ICMP_HOST_UNREACHABLE REPLY");

    ethhdr_t* ether_hdr = (ethhdr_t*) frame->raw;
    iphdr_t* ip_hdr = (iphdr_t*) (frame->raw + sizeof(ethhdr_t));
    icmp_packet_t* icmp = (icmp_packet_t*) (frame->raw + sizeof(ethhdr_t) + sizeof(iphdr_t));
    chirouter_interface_t* iface = frame->in_interface;

    /* Get actual payload size */
    uint32_t payload_size = sizeof(iphdr_t) + 8;
    chilog(DEBUG, "Payload_size= %d", payload_size);
    chilog(DEBUG, "Frame->length= %d", frame->length);

    int reply_len = sizeof(ethhdr_t) + sizeof(iphdr_t) + payload_size + 8;

    chilog(DEBUG, "reply_len= %d", reply_len);

    uint8_t* reply = (uint8_t*) malloc (sizeof(uint8_t) * reply_len);
    memset(reply, 0, reply_len);

    ethhdr_t* reply_ether_hdr = (ethhdr_t*) reply;
    iphdr_t* reply_ip_hdr = (iphdr_t*) (reply + sizeof(ethhdr_t));
    icmp_packet_t* reply_icmp = (icmp_packet_t*) (reply + sizeof(ethhdr_t) + sizeof(iphdr_t));

    /* Construct reply ETH_HDR */
    memcpy(reply_ether_hdr->dst, ether_hdr->src, ETHER_ADDR_LEN);
    memcpy(reply_ether_hdr->src, iface->mac, ETHER_ADDR_LEN);
    reply_ether_hdr->type = htons(ETHERTYPE_IP);

    /* Construct reply IP_HDR */
    reply_ip_hdr->ihl = 5;
    reply_ip_hdr->version = 4;
    reply_ip_hdr->tos = 0; // What is this
    reply_ip_hdr->len = htons(reply_len - sizeof(ethhdr_t)); // ip header + payload
    reply_ip_hdr->ttl = 64;
    reply_ip_hdr->id = ip_hdr->id;
    reply_ip_hdr->off = 0; 
    reply_ip_hdr->proto = IPPROTO_ICMP;
    reply_ip_hdr->src = iface->ip.s_addr;
    reply_ip_hdr->dst = ip_hdr->src;

    /* Compute checksum last! */
    reply_ip_hdr->cksum = 0;
    reply_ip_hdr->cksum = cksum(reply_ip_hdr, sizeof(iphdr_t));
    

    chilog_ip(DEBUG, reply_ip_hdr, LOG_OUTBOUND);
    chilog(DEBUG, "IP ihl: %d, ver: %d", reply_ip_hdr->ihl, reply_ip_hdr->version);
    chilog(DEBUG, "ip_hdr->len = %d", sizeof(iphdr_t));

    /* Construct reply ICMP packet */
    reply_icmp->type = type;
    reply_icmp->code = code;
    reply_icmp->dest_unreachable.next_mtu = 0;
    memcpy(reply_icmp->dest_unreachable.payload, ip_hdr, payload_size);
    reply_icmp->dest_unreachable.unused = 0;
    reply_icmp->chksum = 0;
    reply_icmp->chksum = cksum(reply_icmp, 8 + payload_size);

    chilog_icmp(DEBUG, reply_icmp, LOG_OUTBOUND);

    chirouter_send_frame(ctx, frame->in_interface, reply, reply_len);
}



/*
* foward_datagram - constructs a frame containing ICMP host 
*   unreachable message and sends it host.
*
* ctx: Router context
*
* frame: The original ICMP request frame
*
* returns: Nothing
*/
void forward_datagram(chirouter_ctx_t *ctx, ethernet_frame_t *frame, \
    chirouter_arpcache_entry_t* entry, chirouter_interface_t* iface) {

    chilog(DEBUG, "Starting to Forward...");

    // ethhdr_t* ether_hdr = (ethhdr_t*) frame->raw;
    iphdr_t* incoming_ip_hdr = (iphdr_t*) (frame->raw + sizeof(ethhdr_t));
    // chirouter_interface_t* iface = NULL;

    // struct in_addr dst;
    // for(int i = 0; i < ctx->num_rtable_entries; i++) {
    //     chilog(DEBUG, "Checking IP: routing table: %d, incoming: %d", \
    //         ctx->routing_table[i].dest.s_addr, incoming_ip_hdr->dst & ctx->routing_table[i].mask.s_addr);
    //     if (ctx->routing_table[i].dest.s_addr == (incoming_ip_hdr->dst \
    //         & ctx->routing_table[i].mask.s_addr)) {
    //         iface = ctx->routing_table[i].interface;
    //     }
    // }

    int msg_len = sizeof(ethhdr_t) + ntohs(incoming_ip_hdr->len);
    uint8_t* msg = (uint8_t*) malloc (sizeof(uint8_t) * msg_len);
    memset(msg, 0, msg_len);

    chilog(DEBUG, "Forwarded msg_len= %d", msg_len);

    ethhdr_t* forward_ether_hdr = (ethhdr_t*) msg;
    iphdr_t* forward_ip_hdr = (iphdr_t*) (msg + sizeof(ethhdr_t));
    uint8_t* forward_payload = (uint8_t*) (msg + sizeof(ethhdr_t) + IPV4_ADDR_LEN);

    /* Construct reply ETH_HDR */
    memcpy(forward_ether_hdr->dst, entry->mac, ETHER_ADDR_LEN);
    memcpy(forward_ether_hdr->src, iface->mac, ETHER_ADDR_LEN);
    forward_ether_hdr->type = htons(ETHERTYPE_IP);

    /* Construct reply IP_HDR */
    forward_ip_hdr->ihl = 5;
    forward_ip_hdr->version = 4;
    forward_ip_hdr->tos = 0; // What is this
    forward_ip_hdr->len = incoming_ip_hdr->len;
    forward_ip_hdr->ttl = 64;
    forward_ip_hdr->id = incoming_ip_hdr->id; // What do you set this?
    forward_ip_hdr->off = 0; 
    forward_ip_hdr->proto = incoming_ip_hdr->proto;
    forward_ip_hdr->src = incoming_ip_hdr->src;
    forward_ip_hdr->dst = incoming_ip_hdr->dst;

    /* Compute checksum last! */
    forward_ip_hdr->cksum = 0;
    forward_ip_hdr->cksum = cksum(forward_ip_hdr, sizeof(iphdr_t));
    
    memcpy(forward_payload, frame->raw + sizeof(ethhdr_t) + IPV4_ADDR_LEN, \
        forward_ip_hdr->len - IPV4_ADDR_LEN);

    chirouter_send_frame(ctx, iface, msg, msg_len);

    chilog(DEBUG, "forward complete");
    chilog_ip(DEBUG, forward_ip_hdr, LOG_INBOUND);
}




/*
 * chirouter_process_ethernet_frame - Process a single inbound Ethernet frame
 *
 * This function will get called every time an Ethernet frame is received by
 * a router. This function receives the router context for the router that
 * received the frame, and the inbound frame (the ethernet_frame_t struct
 * contains a pointer to the interface where the frame was received).
 * Take into account that the chirouter code will free the frame after this
 * function returns so, if you need to persist a frame (e.g., because you're
 * adding it to a list of withheld frames in the pending ARP request list)
 * you must make a deep copy of the frame.
 *
 * chirouter can manage multiple routers at once, but does so in a single
 * thread. i.e., it is guaranteed that this function is always called
 * sequentially, and that there will not be concurrent calls to this
 * function. If two routers receive Ethernet frames "at the same time",
 * they will be ordered arbitrarily and processed sequentially, not
 * concurrently (and with each call receiving a different router context)
 *
 * ctx: Router context
 *
 * frame: Inbound Ethernet frame
 *
 * Returns:
 *   0 on success,
 *
 *   1 if a non-critical error happens
 *
 *   -1 if a critical error happens
 *
 *   Note: In the event of a critical error, the entire router will shut down and exit.
 *         You should only return -1 for issues that would prevent the router from
 *         continuing to run normally. Return 1 to indicate that the frame could
 *         not be processed, but that subsequent frames can continue to be processed.
 */
int chirouter_process_ethernet_frame(chirouter_ctx_t *ctx, ethernet_frame_t *frame)
{
    /* Your code goes here */
    chilog(DEBUG, "PROCESSING INCOMING ETTHERNET FRAME");

    ethhdr_t* hdr = (ethhdr_t*) frame->raw;
    iphdr_t* ip_hdr = (iphdr_t*) (frame->raw + sizeof(ethhdr_t));
    arp_packet_t* arp = (arp_packet_t*) (frame->raw + sizeof(ethhdr_t));
    chirouter_interface_t* iface = frame->in_interface;

    chilog_ip(DEBUG, ip_hdr, LOG_INBOUND);



    /* If ARP, check who it is for. If for me, send reply; else ignore. */
    chilog(DEBUG, "hdr->type: %d", htons(hdr->type));
    if (htons(hdr->type) == ETHERTYPE_ARP) {
        chilog(DEBUG, "TYPE IS ETHERTYPE_ARP");
        chilog_arp(DEBUG, arp, LOG_INBOUND);

        arp_packet_t* arp = (arp_packet_t*) (frame->raw + sizeof(ethhdr_t));
        /* Handle ARP REQUESTS */
        if (htons(arp->op) == ARP_OP_REQUEST) {
            chilog(DEBUG, "ARP_OP_REQUEST");
            chirouter_interface_t* interface = frame->in_interface;
            if (arp->tpa == interface->ip.s_addr) {
                chilog(DEBUG, "ARP->TPA == IP.S_ADDR");
                send_arp_reply(ctx, frame);
                return 0;
            }
        }

        /* Handle ARP REPLIES */
        if (htons(arp->op) == ARP_OP_REPLY) {
            chilog(DEBUG, "ARP_OP_REPLY");
            chirouter_interface_t* interface = frame->in_interface;
            if (arp->tpa == interface->ip.s_addr) {
                chilog(DEBUG, "ARP->TPA == IP.S_ADDR");
                /* Add to cache */
                struct in_addr* sender_in = (struct in_addr*) malloc(sizeof(struct in_addr));
                sender_in->s_addr = arp->spa;

                chirouter_arp_cache_add(ctx, sender_in, arp->sha);

                chirouter_arpcache_entry_t* entry = chirouter_arp_cache_lookup(ctx, sender_in);
                chilog(DEBUG, "New entry, MAC=%d, IP=%d",entry->mac, entry->ip.s_addr);
                return 0;
            }
        }
    }

    /* IPv4/ICMP packets */
    /* Check if IP matches interface */
    chilog(DEBUG, "Comparing IP. %d == %d? %d", ip_hdr->dst, iface->ip.s_addr, ip_hdr->dst == iface->ip.s_addr);
    if (ip_hdr->dst == iface->ip.s_addr) {
        if (htons(hdr->type) == ETHERTYPE_IP) {
            icmp_packet_t* icmp = (icmp_packet_t*) (frame->raw + sizeof(ethhdr_t) + sizeof(iphdr_t));
            chilog_icmp(DEBUG, icmp, LOG_INBOUND);

            /* Check TTL == 1, send timeout reply */
            if (ip_hdr->ttl == 1) {
                send_ICMP_error(ctx, frame, ICMPTYPE_TIME_EXCEEDED, 0);
                return 0;
            }

            /* Handle echo requests */
            chilog(DEBUG, "HDR->TYPE is ETHERTYPE_IP");
            if (icmp->type == ICMPTYPE_ECHO_REQUEST) {
                chilog(DEBUG, "ICMP TYPE IS ICMPTYPE_ECHO");
                send_echo_reply(ctx, frame);
                return 0;
            }

            /* Handle TCP/UDP */
            if (ip_hdr->proto == IPPROTO_TCP || ip_hdr->proto == IPPROTO_UDP) {
                chilog(DEBUG, "IPPROTO is TCP/UDP");
                send_ICMP_error(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_PORT_UNREACHABLE);
                return 0;
            }
        }

    } 

    /* Check if IP matches one of other interfaces */
    for(int i = 0; i < ctx->num_interfaces; i++) {
        if (ctx->interfaces[i].ip.s_addr == ip_hdr->dst) {
            chilog(DEBUG, "SENDING ICMP HOST UNREACHABLE BECAUSE IP MATCHES OTHER INTERFACE");
            send_ICMP_error(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_HOST_UNREACHABLE);
            return 0;
        }
    }

    /* Since IP seems to be destined for another host, attempting to forward...*/

    struct in_addr* sender_in = (struct in_addr*) malloc(sizeof(struct in_addr));
    sender_in->s_addr = ip_hdr->dst;
    chirouter_arpcache_entry_t* entry = chirouter_arp_cache_lookup(ctx, sender_in);

    chirouter_interface_t* outgoing_iface;

    /* NOTE : Need to implement a default when no IPs match. Also need to do longest mask*/

    bool no_matching_in_rtable = true;

    for(int i = 0; i < ctx->num_rtable_entries; i++) {
        if (ctx->routing_table[i].dest.s_addr == (sender_in->s_addr
            & ctx->routing_table[i].mask.s_addr)) {
            outgoing_iface = ctx->routing_table[i].interface;
            no_matching_in_rtable = false;
            break;
        }
    }

    if (no_matching_in_rtable) {
        send_ICMP_error(ctx, frame, ICMPTYPE_DEST_UNREACHABLE, ICMPCODE_DEST_NET_UNREACHABLE);
        return 0;
    }

    if(entry) {
        /* Entry found, forward to appropriate interface */
        chilog(DEBUG, "Forwarding IP datagram...");
        forward_datagram(ctx, frame, entry, outgoing_iface);
    }
    else {
        chilog(DEBUG, "Could not find in ARP cache, sending Arp Request...");
        send_arp_request(ctx, frame, outgoing_iface);
    }

    
            /* Check routing table for matching entry */
            // struct in_addr dst;
            // for(int i = 0; i < ctx->num_rtable_entries; i++) {
            //     if (ctx->routing_table[i].dest.s_addr == ip_hdr->dst) {
            //         in_network = true;
            //         dst = ctx->routing_table[i].dest;
            //         break;
            //     }
            // }

            /* Assume only forwarding to SERVER 1, need to send ARP */
            /* Assume interface 1 */
            // uint32_t src = ctx->interfaces[0].ip.s_addr;

    return 0;
}


