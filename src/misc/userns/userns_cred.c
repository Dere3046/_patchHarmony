// SPDX-License-Identifier: GPL-2.0-only

#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/securebits.h>
#include <linux/key.h>

#include "misc.h"
#include "misc_ksym.h"
#include "userns.h"

void droid_lkm_userns_cred_fail_closed(struct cred *new)
{
	if (!new)
		return;
	new->cap_inheritable = CAP_EMPTY_SET;
	new->cap_permitted = CAP_EMPTY_SET;
	new->cap_effective = CAP_EMPTY_SET;
	new->cap_ambient = CAP_EMPTY_SET;
	new->cap_bset = CAP_EMPTY_SET;
	WRITE_ONCE(new->user_ns, droid_lkm_userns_init_uns);
}

int droid_lkm_userns_install_cred(struct cred *new, struct droid_lkm_userns *u)
{
	struct droid_lkm_userns *old_u;
	bool same_ns;

	if (!new)
		return -EINVAL;

	if (!u) {
		old_u = droid_lkm_userns_from_ns(new->user_ns);
		droid_lkm_userns_cred_fail_closed(new);
		if (old_u)
			droid_lkm_userns_put(old_u);
		return -EINVAL;
	}

	same_ns = (new->user_ns == &u->uns);
	if (!same_ns && !droid_lkm_userns_get(u)) {
		old_u = droid_lkm_userns_from_ns(new->user_ns);
		droid_lkm_userns_cred_fail_closed(new);
		if (old_u)
			droid_lkm_userns_put(old_u);
		return -EINVAL;
	}

	new->securebits = SECUREBITS_DEFAULT;
	new->cap_inheritable = CAP_FULL_SET;
	new->cap_permitted = CAP_FULL_SET;
	new->cap_effective = CAP_FULL_SET;
	new->cap_ambient = CAP_FULL_SET;
	new->cap_bset = CAP_FULL_SET;

	if (!u->privileged) {
		cap_lower(new->cap_inheritable, CAP_SETUID);
		cap_lower(new->cap_inheritable, CAP_SETGID);
		cap_lower(new->cap_permitted, CAP_SETUID);
		cap_lower(new->cap_permitted, CAP_SETGID);
		cap_lower(new->cap_effective, CAP_SETUID);
		cap_lower(new->cap_effective, CAP_SETGID);
		cap_lower(new->cap_ambient, CAP_SETUID);
		cap_lower(new->cap_ambient, CAP_SETGID);
		cap_lower(new->cap_bset, CAP_SETUID);
		cap_lower(new->cap_bset, CAP_SETGID);
	}
#ifdef CONFIG_KEYS
	if (new->request_key_auth) {

		if (droid_lkm_misc_ks.key_put) {
			droid_lkm_misc_ks.key_put(new->request_key_auth);
			new->request_key_auth = NULL;
		}
	}
#endif
	if (same_ns)
		return 0;

	old_u = droid_lkm_userns_from_ns(new->user_ns);
	WRITE_ONCE(new->user_ns, &u->uns);
	if (old_u)
		droid_lkm_userns_put(old_u);
	return 0;
}

int droid_lkm_userns_install_current(struct droid_lkm_userns *u)
{
	struct cred *new;
	int ret;

	new = droid_lkm_misc_ks.prepare_creds();
	if (!new)
		return -ENOMEM;

	ret = droid_lkm_userns_install_cred(new, u);
	if (ret) {
		put_cred(new);
		return ret;
	}
	droid_lkm_misc_ks.commit_creds(new);

	return 0;
}
