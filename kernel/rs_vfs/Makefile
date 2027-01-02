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

XATTR_H := $(firstword $(wildcard $(KDIR)/include/linux/xattr.h $(KDIR)/source/include/linux/xattr.h))
ifneq ($(XATTR_H),)
  ifeq ($(shell tr '\n' ' ' < $(XATTR_H) | grep -Eqs 'vfs_getxattr[^;]*struct[[:space:]]+mnt_idmap' && echo 1),1)
    ccflags-y += -DRS_VFS_GETXATTR_IDMAP=1
  else
    ifeq ($(shell tr '\n' ' ' < $(XATTR_H) | grep -Eqs 'vfs_getxattr[^;]*struct[[:space:]]+user_namespace' && echo 1),1)
      ccflags-y += -DRS_VFS_GETXATTR_USERNS=1
    endif
  endif
endif
MOUNT_H := $(firstword $(wildcard $(KDIR)/include/uapi/linux/mount.h $(KDIR)/source/include/uapi/linux/mount.h))
ifneq ($(MOUNT_H),)
  ifeq ($(shell grep -qs 'struct statmount' $(MOUNT_H) && echo 1),1)
    ccflags-y += -DRS_HAVE_STATMOUNT=1
    ifeq ($(shell grep -qs 'mnt_opts' $(MOUNT_H) && echo 1),1)
      ccflags-y += -DRS_STATMOUNT_HAS_OPTS=1
    endif
  endif
endif

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
