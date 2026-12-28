obj-m := droid_lkm.o

KDIR := $(KDIR)
MDIR := $(realpath $(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
# a missing VER must not point at out/ itself
# make clean would wipe every target
ODIR := $(MDIR)/out/$(if $(VER),$(VER),unknown)

DEPS := Type_info KernCall HooKern
include $(MDIR)/mk/deps.mk

# both ko's link the whole type info reader now
# the exports that used to collide are gated upstream (CONFIG_TI_MODNAME)

# optional HooKern features we do not use
DEPS_OBJS_ALL := $(filter-out deps/HooKern/lib/hk_binder.o deps/HooKern/lib/hk_lsm.o,$(DEPS_OBJS_ALL))

# second ko in the same Kbuild: vendor compatibility fixups
#   ghost task fallback for find_task_by_vpid
#   oppo ddl history bounds
VENDOR_VER := $(shell sed -n 's/.*UTS_RELEASE "\([0-9]*\.[0-9]*\).*/\1/p' \
	$(KDIR)/include/generated/utsrelease.h 2>/dev/null)
VENDOR_OPT := $(strip $(if $(filter 5.10 5.15 6.1 6.6 6.12 6.18,$(VENDOR_VER)),m,))
obj-$(VENDOR_OPT) += droid_lkm_vendor.o
DLC_VENDOR_OBJS := src/compat/vendor/compat_main.o src/compat/vendor/ghost.o \
	src/compat/vendor/ddl_hit.o src/compat/vendor/vendor_syms.o \
	src/compat/ds_compat.o src/compat/ds_layout_anchor.o \
	src/hook/ds_hook.o
droid_lkm_vendor-y := $(DLC_VENDOR_OBJS) $(DEPS_OBJS_ALL)

# The outer audit target must use the same feature selection as Kbuild.
ifeq ($(KERNELRELEASE),)
-include $(KDIR)/include/config/auto.conf
endif

# Use each target's own drivers, independently of the misc service host.
ifneq ($(filter 5.10 5.15 6.1 6.6 6.12 6.18 7.3,$(VENDOR_VER)),)
ifneq ($(filter 5.10 5.15,$(VENDOR_VER)),)
# Legacy Clang CFI requires direct calls through the exported interfaces.
NET_CFLAGS := -DDS_NET_DIRECT
else
NET_DEPS := $(DEPS_OBJS_KallRecon)
endif

NET_IP6TABLES := $(if $(filter 6.12 6.18 7.3,$(VENDOR_VER)),$(CONFIG_IP6_NF_IPTABLES_LEGACY),$(CONFIG_IP6_NF_IPTABLES))
ifeq ($(CONFIG_IP6_NF_NAT):$(NET_IP6TABLES):$(CONFIG_NF_NAT),:y:y)
obj-m += ip6table_nat.o
ip6table_nat-y := src/net/ip6table_nat.o $(NET_DEPS)
CFLAGS_src/net/ip6table_nat.o += -I$(srctree) $(NET_CFLAGS)
endif
ifeq ($(CONFIG_MACVLAN):$(CONFIG_NETDEVICES):$(CONFIG_NET_CORE),:y:y)
obj-m += macvlan.o
macvlan-y := src/net/macvlan.o $(NET_DEPS)
CFLAGS_src/net/macvlan.o += -I$(srctree) $(NET_CFLAGS) -DCONFIG_MACVLAN_MODULE=1
endif
endif

# Misc modules in the same Kbuild: container scoped kernel features stock GKI
# leaves out (devtmpfs, fake userns, xt_addrtype). it starts at 5.15: 5.10
# predates the ns_common refcount and the owner plumbing the user namespace work
# is built on, and 6.18 devtmpfs VFS signatures still need porting.
#
# droid_lkm_misc.ko is the shared service host (HooKern / Type_info / rodata /
# status plane); optional features are built exclusively as standalone consumer
# modules (droid_lkm_xt.ko, droid_lkm_devtmpfs.ko, droid_lkm_userns.ko) that
# link only KallRecon and dispatch into droid_lkm_misc.ko via its service API.
MISC_OPT := $(strip $(if $(filter 5.15 6.1 6.6 6.12,$(VENDOR_VER)),m,))
obj-$(MISC_OPT) += droid_lkm_misc.o droid_lkm_xt.o droid_lkm_devtmpfs.o droid_lkm_userns.o

droid_lkm_misc-y := src/misc/misc_main.o \
	src/misc/misc_api.o \
	src/misc/misc_scope.o \
	src/misc/misc_proc.o \
	src/compat/ds_compat.o \
	src/compat/ds_layout_anchor.o \
	src/hook/ds_hook.o \
	$(DEPS_OBJS_ALL)

droid_lkm_xt-y := src/misc/xt/xt_mod.o \
	src/misc/xt/xt_reg.o \
	src/misc/xt/xt_addrtype.o \
	src/misc/xt/xt_AUDIT.o \
	src/misc/xt/xt_CHECKSUM.o \
	src/misc/xt/xt_CLASSIFY.o \
	src/misc/xt/xt_DSCP.o \
	src/misc/xt/xt_HL.o \
	src/misc/xt/xt_HMARK.o \
	src/misc/xt/xt_LED.o \
	src/misc/xt/xt_LOG.o \
	src/misc/xt/xt_MASQUERADE.o \
	src/misc/xt/xt_NETMAP.o \
	src/misc/xt/xt_NFLOG.o \
	src/misc/xt/xt_NFQUEUE.o \
	src/misc/xt/xt_RATEEST.o \
	src/misc/xt/xt_SECMARK.o \
	src/misc/xt/xt_TCPMSS.o \
	src/misc/xt/xt_TCPOPTSTRIP.o \
	src/misc/xt/xt_TEE.o \
	src/misc/xt/xt_TPROXY.o \
	src/misc/xt/xt_TRACE.o \
	src/misc/xt/xt_cgroup.o \
	src/misc/xt/xt_cluster.o \
	src/misc/xt/xt_comment.o \
	src/misc/xt/xt_connlabel.o \
	src/misc/xt/xt_connlimit.o \
	src/misc/xt/xt_conntrack.o \
	src/misc/xt/xt_cpu.o \
	src/misc/xt/xt_dccp.o \
	src/misc/xt/xt_devgroup.o \
	src/misc/xt/xt_dscp.o \
	src/misc/xt/xt_ecn.o \
	src/misc/xt/xt_esp.o \
	src/misc/xt/xt_hl.o \
	src/misc/xt/xt_ipcomp.o \
	src/misc/xt/xt_iprange.o \
	src/misc/xt/xt_l2tp.o \
	src/misc/xt/xt_length.o \
	src/misc/xt/xt_limit.o \
	src/misc/xt/xt_mac.o \
	src/misc/xt/xt_mark.o \
	src/misc/xt/xt_multiport.o \
	src/misc/xt/xt_nat.o \
	src/misc/xt/xt_owner.o \
	src/misc/xt/xt_pkttype.o \
	src/misc/xt/xt_policy.o \
	src/misc/xt/xt_quota.o \
	src/misc/xt/xt_rateest.o \
	src/misc/xt/xt_realm.o \
	src/misc/xt/xt_sctp.o \
	src/misc/xt/xt_socket.o \
	src/misc/xt/xt_state.o \
	src/misc/xt/xt_statistic.o \
	src/misc/xt/xt_string.o \
	src/misc/xt/xt_tcpmss.o \
	src/misc/xt/xt_tcpudp.o \
	src/misc/xt/xt_time.o \
	src/misc/xt/xt_u32.o \
	src/misc/misc_client.o \
	$(DEPS_OBJS_KallRecon)

droid_lkm_devtmpfs-y := src/misc/devtmpfs/devtmpfs_mod.o \
	src/misc/devtmpfs/devtmpfs.o \
	src/misc/misc_client.o \
	$(DEPS_OBJS_KallRecon)

droid_lkm_userns-y := src/misc/userns/userns_mod.o \
	src/misc/misc_ksym.o \
	src/misc/misc_layout.o \
	src/misc/userns/userns_core.o \
	src/misc/userns/userns_map.o \
	src/misc/userns/userns_cred.o \
	src/misc/userns/userns_nsops.o \
	src/misc/userns/userns_owner.o \
	src/misc/userns/userns_proc.o \
	src/misc/userns/userns_ids.o \
	src/misc/userns/userns_selftest.o \
	src/misc/userns/userns_captrace.o \
	src/misc/userns/userns_lsm.o \
	src/misc/userns/userns_hooks.o \
	src/misc/misc_client.o \
	$(DEPS_OBJS_KallRecon)

# the locked unmap entry moved twice, pick the unit by what the target kernel
# carries rather than by a version number
MUNMAP_UNIT := $(shell if grep -qE ' [tT] do_vmi_munmap$$' $(KDIR)/System.map 2>/dev/null; then echo src/main/ipcns/munmap_vmi.o; \
	elif grep -qE ' [tT] do_mas_munmap$$' $(KDIR)/System.map 2>/dev/null; then echo src/main/ipcns/munmap_mas.o; \
	else echo src/main/ipcns/munmap_legacy.o; fi)

NATIVE_PID_OBJ :=
ifeq ($(DROID_LKM_PID_BOTH),1)
ccflags-y += -DDROID_LKM_NATIVE_PID -DDROID_LKM_PID_BOTH
ccflags-y += -I$(src)/src/native -I$(src)/src/native/kernel
ccflags-y += -I$(src)/src/native/compat
NATIVE_PID_OBJ := src/native/kernel/pid_namespace.o \
	src/native/compat/nsproxy.o src/native/compat/pid_namespace.o \
	src/native/shim.o
endif
ifeq ($(DROID_LKM_NATIVE_PID),1)
ccflags-y += -DDROID_LKM_NATIVE_PID
ccflags-y += -I$(src)/src/native -I$(src)/src/native/kernel
ccflags-y += -I$(src)/src/native/compat
NATIVE_PID_OBJ := src/native/kernel/pid_namespace.o \
	src/native/compat/nsproxy.o src/native/compat/pid_namespace.o \
	src/native/shim.o
endif

droid_lkm-y := src/main/core/main.o src/main/core/ds_features.o \
	src/hook/ds_hook.o src/compat/ds_compat.o \
	src/compat/ds_layout_anchor.o \
	$(MUNMAP_UNIT) \
	src/main/core/ds_ksym.o \
	src/main/core/ds_caps.o \
	src/main/core/ds_ti.o \
	src/main/slot/ds_slot.o \
	src/main/pidns/pidns.o \
	src/main/pidns/ds_nsops.o \
	src/main/pidns/ds_proc.o \
	src/main/pidns/ds_status.o \
	$(NATIVE_PID_OBJ) \
	src/main/ipcns/ipcns.o \
	src/main/ipcns/ksym_shim.o \
	src/main/ipcns/ipc_shim.o \
	src/main/ipcns/ipc_util.o \
	src/main/ipcns/ipc_syscall.o \
	src/main/ipcns/sysv/ipc_msg.o \
	src/main/ipcns/sysv/ipc_sem.o \
	src/main/ipcns/sysv/ipc_shm.o \
	src/main/ipcns/sysv/ipc_msgutil.o \
	src/main/ipcns/mqueue/ipc_mqueue.o \
	src/main/ipcns/mqueue/ipc_mqueue_shim.o \
	src/main/ipcns/mqueue/ipc_mq_sysctl.o \
	src/main/ipcns/sysctl/ipc_sysctl.o \
	src/main/ipcns/compat/ipc_compat32.o \
	$(DEPS_OBJS_ALL)

ccflags-y += -std=gnu11
# guarded module text needs landing pads in compiler generated switch tables
ifeq ($(CONFIG_ARM64),y)
ifeq ($(CONFIG_ARM64_PTR_AUTH_KERNEL),y)
ccflags-y += $(call cc-option,-mbranch-protection=pac-ret+bti)
else
ccflags-y += $(call cc-option,-mbranch-protection=bti)
endif
endif

# CALLER_GUARD relies on wrapper calls returning inside THIS_MODULE.
ccflags-y += -fno-optimize-sibling-calls
ccflags-y += -Wno-declaration-after-statement
ccflags-y += -Wno-unused-function
ccflags-y += -Wno-strict-prototypes
ccflags-y += -I$(src)/src -I$(src)/src/compat/vendor
ccflags-y += -I$(src)/src/hook -I$(src)/src/compat
ccflags-y += -I$(src)/src/main/core -I$(src)/src/main/slot -I$(src)/src/main/pidns
ccflags-y += -I$(src)/src/main/ipcns -I$(src)/src/main/ipcns/sysv
ccflags-y += -I$(src)/src/main/ipcns/mqueue -I$(src)/src/main/ipcns/sysctl
ccflags-y += -I$(src)/src/main/ipcns/compat
ccflags-y += -I$(src)/src/misc -I$(src)/src/misc/xt -I$(src)/src/misc/userns
ccflags-y += -I$(src)/src/misc/devtmpfs
ccflags-y += $(addprefix -I$(src)/,$(DEPS_INCS_ALL))

# Only devtmpfs needs drivers/base/base.h from the target kernel.
CFLAGS_src/misc/devtmpfs/devtmpfs.o += -I$(KDIR)/source

# 6.18 turns on -Wmissing-prototypes, and this module both defines kernel
# names the newer kernel stops declaring and exposes entry points through
# headers the shim files do not include; older compilers ignore the flag
ccflags-y += -Wno-missing-prototypes

# KernCall: enable sys_call_table slot patching
# off by default. enable with make DROID_LKM_LAYOUT_FALLBACK=1
ifeq ($(DROID_LKM_LAYOUT_FALLBACK),1)
ccflags-y += -DDROID_LKM_LAYOUT_FALLBACK
endif
ifeq ($(DROID_LKM_LAYOUT_FORCE_BUILD),1)
ccflags-y += -DDROID_LKM_LAYOUT_FORCE_BUILD
endif
ifeq ($(DROID_LKM_LAYOUT_MANUAL),1)
ccflags-y += -DDROID_LKM_LAYOUT_MANUAL
endif
ifneq ($(DROID_LKM_LAYOUT_TEST_BUILD_SHIFT),)
ccflags-y += -DDROID_LKM_LAYOUT_TEST_BUILD_SHIFT=$(DROID_LKM_LAYOUT_TEST_BUILD_SHIFT)
endif
# HooKern linear mapping branch: compute phys via resolved memstart_addr instead of __pa()
# ccflags-y += -DHK_NO_PA
ccflags-y += -DCONFIG_KERNSC_PATCH -DCONFIG_KERNSC_DISCOVER

# Allow testing the network drivers alone on a prepared Android kernel tree.
ifeq ($(DROID_LKM_NET_ONLY),1)
obj-m := $(filter ip6table_nat.o macvlan.o,$(obj-m))
endif

.PHONY: all clean module audit-ko
all:
	@mkdir -p $(sort $(dir $(addprefix $(ODIR)/,$(droid_lkm-y) $(droid_lkm_vendor-y) $(droid_lkm_misc-y) $(droid_lkm_xt-y) $(droid_lkm_devtmpfs-y) $(droid_lkm_userns-y) $(ip6table_nat-y) $(macvlan-y))))
	# 6.18 kbuild derives src from srcroot, older kernels ignore it
	$(MAKE) -C $(KDIR) M=$(ODIR) src=$(MDIR) srcroot=$(MDIR) modules
clean:
	$(MAKE) -C $(KDIR) M=$(ODIR) src=$(MDIR) srcroot=$(MDIR) clean

module:
	gradle -q packageModule

# Audit exactly what this Kbuild selected, including any missing output.
audit-ko:
	$(MDIR)/scripts/audit-ko-relocs.sh $(addprefix $(ODIR)/,$(obj-m:.o=.ko))

$(obj)/%.o: $(src)/%.c $(recordmcount_source) FORCE
	$(call if_changed_rule,cc_o_c)
	$(call cmd,force_checksrc)

$(obj)/%.o: $(src)/%.S FORCE
	$(call if_changed_rule,as_o_S)
