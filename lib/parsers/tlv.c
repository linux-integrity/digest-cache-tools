// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2017-2026 Huawei Technologies Duesseldorf GmbH
 *
 * Author: Roberto Sassu <roberto.sassu@huawei.com>
 *
 * Parse tlv digest lists.
 */

#include <stdio.h>
#include <fcntl.h>
#include <errno.h>

#include <limits.h>
#include <sys/mman.h>
#include <sys/xattr.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <linux/hash_info.h>
#include <linux/xattr.h>
#include <linux/tlv_digest_list.h>
#include <asm/byteorder.h>

#include "tlv_parser.h"
#include "common.h"
#include "parsers.h"

struct tlv_parse_ctx {
	const char *digest_list_path;
	size_t digest_list_path_len;
	__u32 parsed_num_entries;
	enum hash_algo algo;
	enum digest_cache_types digest_type;
	enum ops op;
};

static int parse_digest_list_algo(struct tlv_parse_ctx *ctx,
				  enum tlv_digest_list_fields __unused field,
				  const __u8 *field_data, __u32 field_data_len)
{
	__u16 _algo;

	if (field_data_len != sizeof(__u16))
		return -EINVAL;

	memcpy(&_algo, field_data, field_data_len);

	ctx->algo = __be16_to_cpu(_algo);
	if (ctx->algo >= HASH_ALGO__LAST)
		return -EBADMSG;

	return 0;
}

static int
parse_digest_list_digest_type(struct tlv_parse_ctx *ctx,
			      enum tlv_digest_list_fields __unused field,
			      const __u8 *field_data, __u32 field_data_len)
{
	u16 _tlv_digest_type, tlv_digest_type;

	if (field_data_len != sizeof(__u16))
		return -EINVAL;

	memcpy(&_tlv_digest_type, field_data, field_data_len);
	tlv_digest_type = __be16_to_cpu(_tlv_digest_type);
	if (tlv_digest_type >= TLV_DIGEST_TYPE__LAST)
		return -EBADMSG;

	ctx->digest_type = tlv_digest_types_map[tlv_digest_type];
	return 0;
}

static int parse_entry_digest(struct tlv_parse_ctx *ctx,
			      enum tlv_digest_list_entry_fields __unused field,
			      const __u8 *field_data, __u32 field_data_len)
{
	int i;

	if (ctx->op != OP_SHOW)
		return 0;

	if (field_data_len != (__u32)hash_digest_size[ctx->algo])
		return -EINVAL;

	printf("%s:", hash_algo_name[ctx->algo]);

	for (i = 0; i < hash_digest_size[ctx->algo]; i++)
		printf("%02x", field_data[i]);

	return 0;
}

static int parse_entry_path(struct tlv_parse_ctx *ctx,
			    enum tlv_digest_list_entry_fields __unused field,
			    const __u8 *field_data,
			    __u32 __unused field_data_len)
{
	char *entry_path = (char *)field_data;
	const char *digest_list_filename =
		strrchr(ctx->digest_list_path, '/') + 1;
	int ret, digest_list_filename_len = strlen(digest_list_filename);

	switch (ctx->op) {
	case OP_SHOW:
		printf(" %s %s\n", entry_path,
		       digest_cache_types[ctx->digest_type]);
		ret = 0;
		break;
	case OP_UPDATE_XATTR:
		ret = lgetxattr(entry_path, digest_list_xattr_name(), NULL, 0);
		if (ret <= 0) {
			ret = 0;
			break;
		}
		__attribute__ ((fallthrough));
	case OP_ADD_XATTR:
		ret = lsetxattr(entry_path, digest_list_xattr_name(),
				digest_list_filename, digest_list_filename_len,
				0);
		if (ret < 0)
			printf("Error setting %s on %s, %s\n",
			       digest_list_xattr_name(), entry_path,
			       strerror(errno));
		ret = 0;
		break;
	case OP_RM_XATTR:
		ret = lremovexattr(entry_path, digest_list_xattr_name());
		if (ret < 0 && errno != ENODATA)
			printf("Error removing %s from %s, %s\n",
			       digest_list_xattr_name(), entry_path,
			       strerror(errno));
		ret = 0;
		break;
	default:
		ret = -EOPNOTSUPP;
		break;
	}

	return ret;
}

static int digest_list_entry_callback(void * callback_data, __u16 field,
				      const __u8 *field_data,
				      __u32 field_data_len)
{
	struct tlv_parse_ctx *ctx = (struct tlv_parse_ctx *)callback_data;
	int ret;

	switch (field) {
	case TLV_DIGEST_LIST_ENTRY_DIGEST:
		ret = parse_entry_digest(ctx, field, field_data,
					 field_data_len);
		break;
	case TLV_DIGEST_LIST_ENTRY_PATH:
		ret = parse_entry_path(ctx, field, field_data, field_data_len);
		break;
	default:
		pr_debug("Unhandled field %llu\n", field);
		/* Just ignore non-relevant fields. */
		ret = 0;
		break;
	}

	return ret;
}

static int parse_digest_list_entry(struct tlv_parse_ctx *ctx,
				   enum tlv_digest_list_fields __unused field,
				   const __u8 *field_data, __u32 field_data_len)
{
	return tlv_parse(digest_list_entry_callback, ctx, field_data,
			 field_data_len);
}

static int digest_list_callback(void *callback_data, __u16 field,
				const __u8 *field_data,
				__u32 field_data_len)
{
	struct tlv_parse_ctx *ctx = (struct tlv_parse_ctx *)callback_data;
	int ret;

	switch (field) {
	case TLV_DIGEST_LIST_ALGO:
		ret = parse_digest_list_algo(ctx, field, field_data,
					     field_data_len);
		break;
	case TLV_DIGEST_LIST_DIGEST_TYPE:
		ret = parse_digest_list_digest_type(ctx, field, field_data,
						    field_data_len);
		break;
	case TLV_DIGEST_LIST_ENTRY:
		ret = parse_digest_list_entry(ctx, field, field_data,
					      field_data_len);
		break;
	default:
		pr_debug("Unhandled field %llu\n", field);
		/* Just ignore non-relevant fields. */
		ret = 0;
		break;
	}

	return ret;
}

int tlv_list_parse(const char *digest_list_path, __u8 *data, size_t data_len,
		   enum ops op)
{
	struct tlv_parse_ctx ctx = {
		.op = op, .digest_list_path = digest_list_path,
		.digest_list_path_len = strlen(digest_list_path)
	};

	return tlv_parse(digest_list_callback, &ctx, data, data_len);
}
