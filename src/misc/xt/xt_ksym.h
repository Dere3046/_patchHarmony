// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_XT_KSYM_H
#define DROID_LKM_MISC_XT_KSYM_H

#include <linux/types.h>

/* All slots are void pointers assigned to exact local function pointers to preserve KCFI types */
struct droid_lkm_xt_ksym {
	void *xt_register_matches;
	void *xt_unregister_matches;
	void *xt_register_match;
	void *xt_unregister_match;
	void *xt_register_targets;
	void *xt_unregister_targets;
	void *xt_register_target;
	void *xt_unregister_target;
	void *xt_find_match;
	void *xt_find_target;
	void *xt_compat_lock;
	void *xt_compat_match_offset;
	void *inet_dev_addr_type;
	void *__ipv6_addr_type;
	void *__nf_ip6_route;
	void *ipv6_chk_addr;
#ifdef DROID_LKM_XT_EXTRA
	void *__seq_open_private;
	void *audit_enabled;
	void *audit_log_end;
	void *audit_log_format;
	void *audit_log_start;
	void *bpf_prog_create;
	void *bpf_prog_destroy;
	void *bpf_prog_get_type_dev;
	void *bpf_prog_get_type_path;
	void *cgroup_get_from_path;
	void *class_create;
	void *class_destroy;
	void *css_put;
	void *device_create;
	void *device_destroy;
	void *gen_estimator_read;
	void *gen_kill_estimator;
	void *gen_new_estimator;
	void *in4_pton;
	void *in6_pton;
	void *init_net;
	void *ipv6_find_hdr;
	void *ipv6_skip_exthdr;
	void *kobject_uevent;
	void *kobject_uevent_env;
	void *led_trigger_blink_oneshot;
	void *led_trigger_event;
	void *led_trigger_register;
	void *led_trigger_unregister;
	void *nf_conncount_count;
	void *nf_conncount_destroy;
	void *nf_conncount_init;
	void *nf_connlabels_get;
	void *nf_connlabels_put;
	void *nf_conntrack_helper_put;
	void *nf_conntrack_helper_try_module_get;
	void *nf_ct_destroy;
	void *nf_ct_ecache_ext_add;
	void *nf_ct_get_tuplepr;
	void *nf_ct_helper_ext_add;
	void *nf_ct_netns_get;
	void *nf_ct_netns_put;
	void *nf_ct_tmpl_alloc;
	void *nf_ct_tmpl_free;
	void *nf_ct_zone_dflt;
	void *nf_defrag_ipv4_disable;
	void *nf_defrag_ipv4_enable;
	void *nf_defrag_ipv6_disable;
	void *nf_defrag_ipv6_enable;
	void *nf_dup_ipv4;
	void *nf_dup_ipv6;
	void *nf_log_packet;
	void *nf_logger_find_get;
	void *nf_logger_put;
	void *nf_nat_masquerade_ipv4;
	void *nf_nat_masquerade_ipv6;
	void *nf_nat_setup_info;
	void *nf_route;
	void *nf_sk_lookup_slow_v4;
	void *nf_sk_lookup_slow_v6;
	void *nf_tproxy_get_sock_v4;
	void *nf_tproxy_get_sock_v6;
	void *nf_tproxy_handle_time_wait4;
	void *nf_tproxy_handle_time_wait6;
	void *nf_tproxy_laddr4;
	void *nf_tproxy_laddr6;
	void *proc_create_data;
	void *proc_create_seq_private;
	void *proc_mkdir;
	void *register_netdevice_notifier;
	void *register_pernet_subsys;
	void *remove_proc_entry;
	void *security_secctx_to_secid;
	void *security_secmark_refcount_dec;
	void *security_secmark_refcount_inc;
	void *security_secmark_relabel_packet;
	void *seq_lseek;
	void *seq_read;
	void *seq_release_private;
	void *skb_checksum_help;
	void *skb_ensure_writable;
	void *skb_find_text;
	void *sys_tz;
	void *textsearch_destroy;
	void *textsearch_prepare;
	void *unregister_netdevice_notifier;
	void *unregister_pernet_subsys;
	void *xt_check_proc_name;
	void *xt_tee_enabled;
#endif
};

extern struct droid_lkm_xt_ksym droid_lkm_xt_ks;
extern bool droid_lkm_xt_kernel_has_compat;
extern u32 droid_lkm_xt_match_me_off;
extern u32 droid_lkm_xt_target_me_off;

void droid_lkm_xt_ksym_init(void);
void droid_lkm_xt_layout_init(void);

#endif
