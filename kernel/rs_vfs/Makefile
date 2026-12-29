obj-m += rs_vfs.o
ccflags-y += -Wno-incompatible-pointer-types-discards-qualifiers \
	     -I$(KDIR)/security/selinux \
	     -I$(KDIR)/source/security/selinux/include \
	     -I$(KDIR)/source/security/selinux/ss \
	     -I$(KDIR)/security/selinux

ifneq ($(wildcard $(KDIR)/include/linux/fs_struct.h $(KDIR)/source/include/linux/fs_struct.h),)
  ifeq ($(shell grep -qs 'seqlock_t[[:space:]]\+seq' $(KDIR)/include/linux/fs_struct.h $(KDIR)/source/include/linux/fs_struct.h && echo 1),1)
    ccflags-y += -DRS_FS_HAS_SEQLOCK=1
  endif
endif

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
