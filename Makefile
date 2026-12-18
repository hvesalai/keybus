obj-m += keybusdev.o

keybusdev-objs := keybus-dev.o keybus-protocol.o

all:
	$(MAKE) -C /lib/modules/$(shell uname -r)/build M=$(CURDIR) modules

clean:
	$(MAKE) -C /lib/modules/$(shell uname -r)/build M=$(CURDIR) clean

modules_install:
	$(MAKE) -C /lib/modules/$(shell uname -r)/build M=$(CURDIR) modules_install
