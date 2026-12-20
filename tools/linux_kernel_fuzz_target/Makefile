obj-m += bloghv_kfuzz_demo.o
ccflags-y += -g -DBLOGHV_COVERAGE -fsanitize-coverage=trace-pc,trace-cmp
# The tools copy all files into one directory. In the source tree, the header is one up.
ccflags-y += -I$(src) -I$(src)/..

# The kernel tells GCC that signed integers wrap around, which turns this check off. The
# kernel has no handler for it either, so a finding raises an invalid-instruction exception.
ifeq ($(SANITIZE),1)
ccflags-y += -fno-wrapv -fsanitize=signed-integer-overflow -fsanitize-trap=signed-integer-overflow
endif

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
