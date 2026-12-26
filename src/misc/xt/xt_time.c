// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/time.h>
#include <linux/types.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_time.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
/* the kernel timezone, a data symbol so it is resolved by name as well */
static struct timezone *droid_lkm_misc_xt_time_sys_tz;

struct xtm {
	u_int8_t month;    /* (1-12) */
	u_int8_t monthday; /* (1-31) */
	u_int8_t weekday;  /* (1-7) */
	u_int8_t hour;     /* (0-23) */
	u_int8_t minute;   /* (0-59) */
	u_int8_t second;   /* (0-59) */
	unsigned int dse;
};

static const u_int16_t days_since_year[] = {
	0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334,
};

static const u_int16_t days_since_leapyear[] = {
	0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335,
};

/* newest year first, so the lookup walks back from the current one */
enum {
	DSE_FIRST = 2039,
	SECONDS_PER_DAY = 86400,
};

static const u_int16_t days_since_epoch[] = {
	/* 2039 - 2030 */
	25202, 24837, 24472, 24106, 23741, 23376, 23011, 22645, 22280, 21915,
	/* 2029 - 2020 */
	21550, 21184, 20819, 20454, 20089, 19723, 19358, 18993, 18628, 18262,
	/* 2019 - 2010 */
	17897, 17532, 17167, 16801, 16436, 16071, 15706, 15340, 14975, 14610,
	/* 2009 - 2000 */
	14245, 13879, 13514, 13149, 12784, 12418, 12053, 11688, 11323, 10957,
	/* 1999 - 1990 */
	10592, 10227, 9862, 9496, 9131, 8766, 8401, 8035, 7670, 7305,
	/* 1989 - 1980 */
	6940, 6574, 6209, 5844, 5479, 5113, 4748, 4383, 4018, 3652,
	/* 1979 - 1970 */
	3287, 2922, 2557, 2191, 1826, 1461, 1096, 730, 365, 0,
};

static inline bool is_leap(unsigned int y)
{
	return y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
}

/*
 * each packet carries a seconds since the epoch stamp, matching needs it turned back into a
 * date, in three steps so the expensive ones only run when the cheap ones passed
 */
static inline unsigned int localtime_1(struct xtm *r, time64_t time)
{
	unsigned int v, w;

	/* a day is 86400s, so hour and minute come out with two divisions */
	div_u64_rem(time, SECONDS_PER_DAY, &v);
	r->second = v % 60;
	w         = v / 60;
	r->minute = w % 60;
	r->hour   = w / 60;
	return v;
}

static inline void localtime_2(struct xtm *r, time64_t time)
{
	/* days since the epoch, then the weekday, 1970-01-01 was a thursday */
	r->dse = div_u64(time, SECONDS_PER_DAY);

	/*
	 * -1 and +1 map sunday onto 7
	 */
	r->weekday = (4 + r->dse - 1) % 7 + 1;
}

static void localtime_3(struct xtm *r, time64_t time)
{
	unsigned int year, i, w = r->dse;

	/* the table runs backwards, so the first entry below w is the year */
	for (i = 0, year = DSE_FIRST; days_since_epoch[i] > w;
	    ++i, --year)
		/* just loop */;

	w -= days_since_epoch[i];

	/* the month table works the same way */
	if (is_leap(year)) {
		for (i = ARRAY_SIZE(days_since_leapyear) - 1;
		    i > 0 && days_since_leapyear[i] > w; --i)
			/* just loop */;
		r->monthday = w - days_since_leapyear[i] + 1;
	} else {
		for (i = ARRAY_SIZE(days_since_year) - 1;
		    i > 0 && days_since_year[i] > w; --i)
			/* just loop */;
		r->monthday = w - days_since_year[i] + 1;
	}

	r->month    = i + 1;
}

static bool
time_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_time_info *info = par->matchinfo;
	unsigned int packet_time;
	struct xtm current_time;
	time64_t stamp;

	/*
	 * real time is needed here, skb->tstamp and __net_timestamp() carry the
	 * monotonic clock and touching them breaks tx timestamping
	 */
	stamp = ktime_get_real_seconds();

	if (info->flags & XT_TIME_LOCAL_TZ)
		/* adjust for the local timezone */
		stamp -= 60 * droid_lkm_misc_xt_time_sys_tz->tz_minuteswest;

	/*
	 * the match holds when now is inside the date range, the monthday mask,
	 * the weekday mask and the daytime range
	 */
	if (stamp < info->date_start || stamp > info->date_stop)
		return false;

	packet_time = localtime_1(&current_time, stamp);

	if (info->daytime_start < info->daytime_stop) {
		if (packet_time < info->daytime_start ||
		    packet_time > info->daytime_stop)
			return false;
	} else {
		if (packet_time < info->daytime_start &&
		    packet_time > info->daytime_stop)
			return false;

		/*
		 * with XT_TIME_CONTIGUOUS "23:00 to 01:00" matches two hours
		 * starting monday 23:00, the stamp moves back one day
		 */
		if ((info->flags & XT_TIME_CONTIGUOUS) &&
		     packet_time <= info->daytime_stop)
			stamp -= SECONDS_PER_DAY;
	}

	localtime_2(&current_time, stamp);

	if (!(info->weekdays_match & (1 << current_time.weekday)))
		return false;

	/* skip the monthday work when every day matches anyway */
	if (info->monthdays_match != XT_TIME_ALL_MONTHDAYS) {
		localtime_3(&current_time, stamp);
		if (!(info->monthdays_match & (1 << current_time.monthday)))
			return false;
	}

	return true;
}

static int time_mt_check(const struct xt_mtchk_param *par)
{
	const struct xt_time_info *info = par->matchinfo;

	if (info->daytime_start > XT_TIME_MAX_DAYTIME ||
	    info->daytime_stop > XT_TIME_MAX_DAYTIME) {
		pr_info_ratelimited("invalid argument, start or stop time greater than 23:59:59\n");
		return -EDOM;
	}

	if (info->flags & ~XT_TIME_ALL_FLAGS) {
		pr_info_ratelimited("unknown flags 0x%x\n",
				    info->flags & ~XT_TIME_ALL_FLAGS);
		return -EINVAL;
	}

	if ((info->flags & XT_TIME_CONTIGUOUS) &&
	     info->daytime_start < info->daytime_stop)
		return -EINVAL;

	return 0;
}

static struct xt_match xt_time_mt_reg __read_mostly = {
	.name		= "time",
	.family		= NFPROTO_UNSPEC,
	.match		= time_mt,
	.checkentry	= time_mt_check,
	.matchsize	= sizeof(struct xt_time_info),
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_time_up;

int droid_lkm_misc_xt_time_init(void)
{
	int ret;

	droid_lkm_misc_xt_time_sys_tz = (struct timezone *)
		droid_lkm_xt_ks.sys_tz;
	if (!droid_lkm_misc_xt_time_sys_tz) {
		droid_lkm_misc_report("xt/time", "unsupported", "sys_tz");
		return 1;
	}

	ret = xt_register_matches(&xt_time_mt_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt time register failed: %d\n", ret);
		droid_lkm_misc_report("xt/time", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_time_up = true;
	droid_lkm_misc_report_counted("xt/time", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_time_exit(void)
{
	if (!droid_lkm_misc_xt_time_up)
		return;

	xt_unregister_matches(&xt_time_mt_reg, 1);
	droid_lkm_misc_xt_time_up = false;
}
