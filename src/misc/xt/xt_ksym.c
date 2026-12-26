// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>

#include "misc.h"
#include "misc_svc.h"
#include "xt_ksym.h"

struct droid_lkm_xt_ksym droid_lkm_xt_ks;
bool droid_lkm_xt_kernel_has_compat = true;
u32 droid_lkm_xt_match_me_off;
u32 droid_lkm_xt_target_me_off;

struct droid_lkm_xt_ksym_entry {
	const char *name;
	void **slot;
};

#define XT_KSYM(_name)	{ #_name, &droid_lkm_xt_ks._name }

static const struct droid_lkm_xt_ksym_entry droid_lkm_xt_ksym_tab[] = {
	XT_KSYM(xt_register_matches),
	XT_KSYM(xt_unregister_matches),
	XT_KSYM(xt_register_match),
	XT_KSYM(xt_unregister_match),
	XT_KSYM(xt_register_targets),
	XT_KSYM(xt_unregister_targets),
	XT_KSYM(xt_register_target),
	XT_KSYM(xt_unregister_target),
	XT_KSYM(xt_find_match),
	XT_KSYM(xt_find_target),
	XT_KSYM(xt_compat_lock),
	XT_KSYM(xt_compat_match_offset),
	XT_KSYM(inet_dev_addr_type),
	XT_KSYM(__ipv6_addr_type),
	XT_KSYM(__nf_ip6_route),
	XT_KSYM(ipv6_chk_addr),
#ifdef DROID_LKM_XT_EXTRA
	XT_KSYM(__seq_open_private),
	XT_KSYM(audit_enabled),
	XT_KSYM(audit_log_end),
	XT_KSYM(audit_log_format),
	XT_KSYM(audit_log_start),
	XT_KSYM(bpf_prog_create),
	XT_KSYM(bpf_prog_destroy),
	XT_KSYM(bpf_prog_get_type_dev),
	XT_KSYM(bpf_prog_get_type_path),
	XT_KSYM(cgroup_get_from_path),
	XT_KSYM(class_create),
	XT_KSYM(class_destroy),
	XT_KSYM(css_put),
	XT_KSYM(device_create),
	XT_KSYM(device_destroy),
	XT_KSYM(gen_estimator_read),
	XT_KSYM(gen_kill_estimator),
	XT_KSYM(gen_new_estimator),
	XT_KSYM(in4_pton),
	XT_KSYM(in6_pton),
	XT_KSYM(init_net),
	XT_KSYM(ipv6_find_hdr),
	XT_KSYM(ipv6_skip_exthdr),
	XT_KSYM(kobject_uevent),
	XT_KSYM(kobject_uevent_env),
	XT_KSYM(led_trigger_blink_oneshot),
	XT_KSYM(led_trigger_event),
	XT_KSYM(led_trigger_register),
	XT_KSYM(led_trigger_unregister),
	XT_KSYM(nf_conncount_count),
	XT_KSYM(nf_conncount_destroy),
	XT_KSYM(nf_conncount_init),
	XT_KSYM(nf_connlabels_get),
	XT_KSYM(nf_connlabels_put),
	XT_KSYM(nf_conntrack_helper_put),
	XT_KSYM(nf_conntrack_helper_try_module_get),
	XT_KSYM(nf_ct_destroy),
	XT_KSYM(nf_ct_ecache_ext_add),
	XT_KSYM(nf_ct_get_tuplepr),
	XT_KSYM(nf_ct_helper_ext_add),
	XT_KSYM(nf_ct_netns_get),
	XT_KSYM(nf_ct_netns_put),
	XT_KSYM(nf_ct_tmpl_alloc),
	XT_KSYM(nf_ct_tmpl_free),
	XT_KSYM(nf_ct_zone_dflt),
	XT_KSYM(nf_defrag_ipv4_disable),
	XT_KSYM(nf_defrag_ipv4_enable),
	XT_KSYM(nf_defrag_ipv6_disable),
	XT_KSYM(nf_defrag_ipv6_enable),
	XT_KSYM(nf_dup_ipv4),
	XT_KSYM(nf_dup_ipv6),
	XT_KSYM(nf_log_packet),
	XT_KSYM(nf_logger_find_get),
	XT_KSYM(nf_logger_put),
	XT_KSYM(nf_nat_masquerade_ipv4),
	XT_KSYM(nf_nat_masquerade_ipv6),
	XT_KSYM(nf_nat_setup_info),
	XT_KSYM(nf_route),
	XT_KSYM(nf_sk_lookup_slow_v4),
	XT_KSYM(nf_sk_lookup_slow_v6),
	XT_KSYM(nf_tproxy_get_sock_v4),
	XT_KSYM(nf_tproxy_get_sock_v6),
	XT_KSYM(nf_tproxy_handle_time_wait4),
	XT_KSYM(nf_tproxy_handle_time_wait6),
	XT_KSYM(nf_tproxy_laddr4),
	XT_KSYM(nf_tproxy_laddr6),
	XT_KSYM(proc_create_data),
	XT_KSYM(proc_create_seq_private),
	XT_KSYM(proc_mkdir),
	XT_KSYM(register_netdevice_notifier),
	XT_KSYM(register_pernet_subsys),
	XT_KSYM(remove_proc_entry),
	XT_KSYM(security_secctx_to_secid),
	XT_KSYM(security_secmark_refcount_dec),
	XT_KSYM(security_secmark_refcount_inc),
	XT_KSYM(security_secmark_relabel_packet),
	XT_KSYM(seq_lseek),
	XT_KSYM(seq_read),
	XT_KSYM(seq_release_private),
	XT_KSYM(skb_checksum_help),
	XT_KSYM(skb_ensure_writable),
	XT_KSYM(skb_find_text),
	XT_KSYM(sys_tz),
	XT_KSYM(textsearch_destroy),
	XT_KSYM(textsearch_prepare),
	XT_KSYM(unregister_netdevice_notifier),
	XT_KSYM(unregister_pernet_subsys),
	XT_KSYM(xt_check_proc_name),
	XT_KSYM(xt_tee_enabled),
#endif
};

void droid_lkm_xt_ksym_init(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(droid_lkm_xt_ksym_tab); i++)
		*droid_lkm_xt_ksym_tab[i].slot =
			(void *)droid_lkm_misc_sym(droid_lkm_xt_ksym_tab[i].name);
}

void droid_lkm_xt_layout_init(void)
{
	u32 sz = 0, off = 0, msz = 0;

	if (!dlm_ti_struct_size("xt_match", &sz)) {
		droid_lkm_xt_kernel_has_compat =
			(dlm_ti_member_offset("xt_match", "compat_from_user",
					      &off, &msz) == 0);
	} else {
		droid_lkm_xt_kernel_has_compat =
			(droid_lkm_xt_ks.xt_compat_lock ||
			 droid_lkm_xt_ks.xt_compat_match_offset);
	}

	if (!dlm_ti_member_offset("xt_match", "me", &off, &msz))
		droid_lkm_xt_match_me_off = off;
	else
		droid_lkm_xt_match_me_off = 0;

	if (!dlm_ti_member_offset("xt_target", "me", &off, &msz))
		droid_lkm_xt_target_me_off = off;
	else
		droid_lkm_xt_target_me_off = 0;
}
