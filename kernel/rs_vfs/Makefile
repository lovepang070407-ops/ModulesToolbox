obj-m += rs_vfs.o
ccflags-y += -Wno-incompatible-pointer-types-discards-qualifiers \
	     -I$(KDIR)/security/selinux \
	     -I$(KDIR)/source/security/selinux/include \
	     -I$(KDIR)/source/security/selinux/ss \
	     -I$(KDIR)/security/selinux

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
