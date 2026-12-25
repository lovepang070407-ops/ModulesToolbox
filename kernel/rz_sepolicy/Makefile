obj-m += rz_sepolicy.o
ccflags-y += -I$(KDIR)/security/selinux \
             -I$(KDIR)/source/security/selinux/include \
             -I$(KDIR)/source/security/selinux/ss \
             -I$(KDIR)/source/security/selinux

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean