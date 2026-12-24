// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <linux/slab.h>
#include <linux/leds.h>
#include <linux/mutex.h>
#include <linux/version.h>

#include <linux/netfilter/xt_LED.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* the target registration entry points have no thunk in the shared table */
__maybe_unused static int (*xt_register_targets_fn)(struct xt_target *target, unsigned int n);
__maybe_unused static void (*xt_unregister_targets_fn)(struct xt_target *target, unsigned int n);

/* the device trims its ksymtab, so every kernel symbol is resolved by name */
static int (*led_trigger_register_fn)(struct led_trigger *trigger);
static void (*led_trigger_unregister_fn)(struct led_trigger *trigger);
static void (*led_trigger_event_fn)(struct led_trigger *trigger, enum led_brightness event);
static void (*led_trigger_blink_oneshot_fn)(struct led_trigger *trigger, unsigned long delay_on, unsigned long delay_off, int invert);


static LIST_HEAD(xt_led_triggers);
static DEFINE_MUTEX(xt_led_mutex);

/*
 * This is declared in here (the kernel module) only, to avoid having these
 * dependencies in userspace code.  This is what xt_led_info.internal_data
 * points to.
 */
struct xt_led_info_internal {
	struct list_head list;
	int refcnt;
	char *trigger_id;
	struct led_trigger netfilter_led_trigger;
	struct timer_list timer;
};

#define XT_LED_BLINK_DELAY 50 /* ms */

static __nocfi noinline unsigned int
led_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_led_info *ledinfo = par->targinfo;
	struct xt_led_info_internal *ledinternal = ledinfo->internal_data;

	/*
	 * If "always blink" is enabled, and there's still some time until the
	 * LED will switch off, briefly switch it off now.
	 */
	if ((ledinfo->delay > 0) && ledinfo->always_blink &&
	    timer_pending(&ledinternal->timer))
		led_trigger_blink_oneshot_fn(&ledinternal->netfilter_led_trigger,
					  XT_LED_BLINK_DELAY, XT_LED_BLINK_DELAY, 1);
	else
		led_trigger_event_fn(&ledinternal->netfilter_led_trigger, LED_FULL);

	/* If there's a positive delay, start/update the timer */
	if (ledinfo->delay > 0) {
		mod_timer(&ledinternal->timer,
			  jiffies + msecs_to_jiffies(ledinfo->delay));

	/* Otherwise if there was no delay given, blink as fast as possible */
	} else if (ledinfo->delay == 0) {
		led_trigger_event_fn(&ledinternal->netfilter_led_trigger, LED_OFF);
	}

	/* else the delay is negative, which means switch on and stay on */

	return XT_CONTINUE;
}

static __nocfi noinline void led_timeout_callback(struct timer_list *t)
{
	struct xt_led_info_internal *ledinternal = from_timer(ledinternal, t,
							      timer);

	led_trigger_event_fn(&ledinternal->netfilter_led_trigger, LED_OFF);
}

static struct xt_led_info_internal *led_trigger_lookup(const char *name)
{
	struct xt_led_info_internal *ledinternal;

	list_for_each_entry(ledinternal, &xt_led_triggers, list) {
		if (!strcmp(name, ledinternal->netfilter_led_trigger.name)) {
			return ledinternal;
		}
	}
	return NULL;
}

static __nocfi noinline int led_tg_check(const struct xt_tgchk_param *par)
{
	struct xt_led_info *ledinfo = par->targinfo;
	struct xt_led_info_internal *ledinternal;
	int err;

	/* Bail out if empty string or not a string at all. */
	if (ledinfo->id[0] == '\0' ||
	    !memchr(ledinfo->id, '\0', sizeof(ledinfo->id)))
		return -EINVAL;

	mutex_lock(&xt_led_mutex);

	ledinternal = led_trigger_lookup(ledinfo->id);
	if (ledinternal) {
		ledinternal->refcnt++;
		goto out;
	}

	err = -ENOMEM;
	ledinternal = kzalloc(sizeof(struct xt_led_info_internal), GFP_KERNEL);
	if (!ledinternal)
		goto exit_mutex_only;

	ledinternal->trigger_id = kstrdup(ledinfo->id, GFP_KERNEL);
	if (!ledinternal->trigger_id)
		goto exit_internal_alloc;

	ledinternal->refcnt = 1;
	ledinternal->netfilter_led_trigger.name = ledinternal->trigger_id;

	err = led_trigger_register_fn(&ledinternal->netfilter_led_trigger);
	if (err) {
		pr_info_ratelimited("Trigger name is already in use.\n");
		goto exit_alloc;
	}

	/* Since the letinternal timer can be shared between multiple targets,
	 * always set it up, even if the current target does not need it
	 */
	timer_setup(&ledinternal->timer, led_timeout_callback, 0);

	list_add_tail(&ledinternal->list, &xt_led_triggers);

out:
	mutex_unlock(&xt_led_mutex);

	ledinfo->internal_data = ledinternal;

	return 0;

exit_alloc:
	kfree(ledinternal->trigger_id);

exit_internal_alloc:
	kfree(ledinternal);

exit_mutex_only:
	mutex_unlock(&xt_led_mutex);

	return err;
}

static __nocfi noinline void led_tg_destroy(const struct xt_tgdtor_param *par)
{
	const struct xt_led_info *ledinfo = par->targinfo;
	struct xt_led_info_internal *ledinternal = ledinfo->internal_data;

	mutex_lock(&xt_led_mutex);

	if (--ledinternal->refcnt) {
		mutex_unlock(&xt_led_mutex);
		return;
	}

	list_del(&ledinternal->list);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
	timer_shutdown_sync(&ledinternal->timer);
#else
	del_timer_sync(&ledinternal->timer);
#endif

	led_trigger_unregister_fn(&ledinternal->netfilter_led_trigger);

	mutex_unlock(&xt_led_mutex);

	kfree(ledinternal->trigger_id);
	kfree(ledinternal);
}

static struct xt_target led_tg_reg __read_mostly = {
	.name		= "LED",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.target		= led_tg,
	.targetsize	= sizeof(struct xt_led_info),
	.usersize	= offsetof(struct xt_led_info, internal_data),
	.checkentry	= led_tg_check,
	.destroy	= led_tg_destroy,
	.me		= THIS_MODULE,
};

int droid_lkm_misc_xt_LED_init(void)
{
	int ret;

	led_trigger_register_fn = (void *)droid_lkm_misc_sym("led_trigger_register");
	if (!led_trigger_register_fn) {
		droid_lkm_misc_report("xt/LED", "unsupported",
				      "led_trigger_register not resolved");
		return 1;
	}
	led_trigger_unregister_fn = (void *)droid_lkm_misc_sym("led_trigger_unregister");
	if (!led_trigger_unregister_fn) {
		droid_lkm_misc_report("xt/LED", "unsupported",
				      "led_trigger_unregister not resolved");
		return 1;
	}
	led_trigger_event_fn = (void *)droid_lkm_misc_sym("led_trigger_event");
	if (!led_trigger_event_fn) {
		droid_lkm_misc_report("xt/LED", "unsupported",
				      "led_trigger_event not resolved");
		return 1;
	}
	led_trigger_blink_oneshot_fn = (void *)droid_lkm_misc_sym("led_trigger_blink_oneshot");
	if (!led_trigger_blink_oneshot_fn) {
		droid_lkm_misc_report("xt/LED", "unsupported",
				      "led_trigger_blink_oneshot not resolved");
		return 1;
	}
	xt_register_targets_fn = (void *)droid_lkm_misc_sym("xt_register_targets");
	if (!xt_register_targets_fn) {
		droid_lkm_misc_report("xt/LED", "unsupported",
				      "xt_register_targets not resolved");
		return 1;
	}
	xt_unregister_targets_fn = (void *)droid_lkm_misc_sym("xt_unregister_targets");
	if (!xt_unregister_targets_fn) {
		droid_lkm_misc_report("xt/LED", "unsupported",
				      "xt_unregister_targets not resolved");
		return 1;
	}

	ret = droid_lkm_xt_register_targets(&led_tg_reg, 1);
	if (ret)
		return ret;

	droid_lkm_misc_report("xt/LED", "ready", "LED");
	return 0;
}

void droid_lkm_misc_xt_LED_exit(void)
{
	droid_lkm_xt_unregister_targets(&led_tg_reg, 1);
}
