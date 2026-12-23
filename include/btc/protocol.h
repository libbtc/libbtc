/*

 The MIT License (MIT)

 Copyright (c) 2015 Jonas Schnelli

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

 */

#ifndef __LIBBTC_PROTOCOL_H__
#define __LIBBTC_PROTOCOL_H__

#include "btc.h"
#include "buffer.h"
#include "cstr.h"
#include "vector.h"

/* before LIBBTC_BEGIN_DECL: headers of the system don't belong into extern "C" */
#ifdef _WIN32
#ifndef _MSC_VER
#include <getopt.h>
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

LIBBTC_BEGIN_DECL

/* the largest payload of a message, the same as in Bitcoin Core (MAX_PROTOCOL_MESSAGE_LENGTH) */
static const unsigned int BTC_MAX_P2P_MSG_SIZE = 4000000;

static const unsigned int BTC_P2P_HDRSZ = 24; //(4 + 12 + 4 + 4)  magic, command, length, checksum

static const uint256 NULLHASH = {0};

enum service_bits {
    BTC_NODE_NETWORK = (1 << 0),
    BTC_NODE_COMPACT_FILTERS = (1 << 6),
};

#define BTC_MSG_VERSION "version"
#define BTC_MSG_VERACK "verack"
#define BTC_MSG_PING "ping"
#define BTC_MSG_PONG "pong"
#define BTC_MSG_GETDATA "getdata"
#define BTC_MSG_GETHEADERS "getheaders"
#define BTC_MSG_HEADERS "headers"
#define BTC_MSG_GETBLOCKS "getblocks"
#define BTC_MSG_BLOCK "block"
#define BTC_MSG_INV "inv"
#define BTC_MSG_TX "tx"

#define BTC_MSG_GETCFILTERS "getcfilters"
#define BTC_MSG_CFILTER "cfilter"

#define BTC_MSG_GETCFHEADERS "getcfheaders"
#define BTC_MSG_CFHEADERS "cfheaders"

#define BTC_MSG_GETCFCHECKPT "getcfcheckpt"
#define BTC_MSG_CFCHECKPT "cfcheckpt"

enum BTC_INV_TYPE {
    BTC_INV_TYPE_ERROR = 0,
    BTC_INV_TYPE_TX = 1,
    BTC_INV_TYPE_BLOCK = 2,
    BTC_INV_TYPE_FILTERED_BLOCK = 3,
    BTC_INV_TYPE_CMPCT_BLOCK = 4,
};

/* the most headers in a "headers" message, and the most entries in an "inv" message */
static const unsigned int MAX_HEADERS_RESULTS = 2000;
static const unsigned int BTC_MAX_INV_SIZE = 50000;
static const int BTC_PROTOCOL_VERSION = 70014;

/* the longest command, without a terminating NUL */
#define BTC_P2P_COMMAND_SIZE 12

typedef struct btc_p2p_msg_hdr_ {
    unsigned char netmagic[4];
    char command[BTC_P2P_COMMAND_SIZE + 1]; /* one byte more than in the message, always NUL terminated */
    uint32_t data_len;
    unsigned char hash[4];
} btc_p2p_msg_hdr;

typedef struct btc_p2p_inv_msg_ {
    uint32_t type;
    uint256 hash;
} btc_p2p_inv_msg;

typedef struct btc_p2p_address_ {
    uint32_t time;
    uint64_t services;
    unsigned char ip[16];
    uint16_t port;
} btc_p2p_address;

typedef struct btc_p2p_version_msg_ {
    int32_t version;
    uint64_t services;
    int64_t timestamp;
    btc_p2p_address addr_recv;
    btc_p2p_address addr_from;
    uint64_t nonce;
    char useragent[128];
    int32_t start_height;
    uint8_t relay;
} btc_p2p_version_msg;

/** getdata message type flags */
static const uint32_t MSG_TYPE_MASK = 0xffffffff >> 2;

/** getdata / inv message types.
 * These numbers are defined by the protocol. When adding a new value, be sure
 * to mention it in the respective BIP.
 */
enum GetDataMsg {
    MSG_TX = 1,
    MSG_BLOCK = 2,
    // ORed into other flags to add witness
    MSG_WITNESS_FLAG = 1 << 30,
    // The following can only occur in getdata. Invs always use TX or BLOCK.
    MSG_FILTERED_BLOCK = 3,  //!< Defined in BIP37
    MSG_CMPCT_BLOCK = 4,     //!< Defined in BIP152
    MSG_WITNESS_BLOCK = MSG_BLOCK | MSG_WITNESS_FLAG, //!< Defined in BIP144
    MSG_WITNESS_TX = MSG_TX | MSG_WITNESS_FLAG,       //!< Defined in BIP144
    MSG_FILTERED_WITNESS_BLOCK = MSG_FILTERED_BLOCK | MSG_WITNESS_FLAG,
};

/* =================================== */
/* VERSION MESSAGE */
/* =================================== */

/* sets a version message*/
LIBBTC_API void btc_p2p_msg_version_init(btc_p2p_version_msg* msg, const btc_p2p_address* addrFrom, const btc_p2p_address* addrTo, const char* strSubVer, bool relay);

/* serialize a p2p "version" message to an existing cstring */
LIBBTC_API void btc_p2p_msg_version_ser(const btc_p2p_version_msg* msg, cstring* buf);

/* deserialize a p2p "version" message
   relay is true if the message ends in front of it, which BIP37 allows */
LIBBTC_API bool btc_p2p_msg_version_deser(btc_p2p_version_msg* msg, struct const_buffer* buf);

/* =================================== */
/* INV MESSAGE */
/* =================================== */

/* sets an inv message-element*/
LIBBTC_API void btc_p2p_msg_inv_init(btc_p2p_inv_msg* msg, uint32_t type, const uint256 hash);

/* serialize a p2p "inv" message to an existing cstring */
LIBBTC_API void btc_p2p_msg_inv_ser(const btc_p2p_inv_msg* msg, cstring* buf);

/* deserialize a p2p "inv" message-element */
LIBBTC_API bool btc_p2p_msg_inv_deser(btc_p2p_inv_msg* msg, struct const_buffer* buf);

/* =================================== */
/* ADDR MESSAGE */
/* =================================== */

/* initializes a p2p address structure */
LIBBTC_API void btc_p2p_address_init(btc_p2p_address* addr);

/* copy over a sockaddr (IPv4/IPv6) to a p2p address struct */
LIBBTC_API void btc_addr_to_p2paddr(const struct sockaddr* addr, btc_p2p_address* addr_out);

/* deserialize a p2p address */
LIBBTC_API bool btc_p2p_deser_addr(unsigned int protocol_version, btc_p2p_address* addr, struct const_buffer* buf);

/* serialize a p2p addr */
LIBBTC_API void btc_p2p_ser_addr(unsigned int protover, const btc_p2p_address* addr, cstring* str_out);

/* copy over a p2p addr to a sockaddr object, addr_out must have room for a sockaddr_in6 (use sockaddr_storage) */
LIBBTC_API void btc_p2paddr_to_addr(const btc_p2p_address* p2p_addr, struct sockaddr* addr_out);

/* =================================== */
/* P2P MSG-HDR */
/* =================================== */

/* deserialize the p2p message header from a buffer (needs BTC_P2P_HDRSZ bytes, otherwise hdr gets zeroed)
   Accepts every content, use btc_p2p_msghdr_is_valid for the data of a peer */
LIBBTC_API void btc_p2p_deser_msghdr(btc_p2p_msg_hdr* hdr, struct const_buffer* buf);

//! false if a header can't be the start of a message: it belongs to a different network, the command
//! contains something else than printable ASCII padded with zeros, or the payload is too large
LIBBTC_API bool btc_p2p_msghdr_is_valid(const btc_p2p_msg_hdr* hdr, const unsigned char netmagic[4]);

//! compares the checksum in the header with the payload, which must have hdr->data_len bytes
LIBBTC_API bool btc_p2p_msg_checksum_ok(const btc_p2p_msg_hdr* hdr, const void* payload);

/* btc_p2p_message_new does malloc a cstring, needs cleanup afterwards!
   returns NULL if the command has more than 12 characters */
LIBBTC_API cstring* btc_p2p_message_new(const unsigned char netmagic[4], const char* command, const void* data, uint32_t data_len);

/* =================================== */
/* GETHEADER MESSAGE */
/* =================================== */

/* creates a getheader message */
LIBBTC_API void btc_p2p_msg_getheaders(const vector* blocklocators, const uint256 hashstop, cstring* str_out);

/* directly deserialize a getheaders message to blocklocators (max. 101), hashstop */
LIBBTC_API bool btc_p2p_deser_msg_getheaders(vector* blocklocators, uint256 hashstop, struct const_buffer* buf);

LIBBTC_END_DECL

#endif // __LIBBTC_PROTOCOL_H__
