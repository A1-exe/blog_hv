# Cross-compile Windows 11 x64 Ring-0 driver (bloghv_wkfuzz.sys) and
# companion usermode controller (trigger_wkfuzz.exe) from Linux using MinGW-w64.
#
# Install MinGW-w64 on Ubuntu/Debian:
#   sudo apt install -y gcc-mingw-w64-x86-64

MINGW_CC ?= x86_64-w64-mingw32-gcc
DDK_INC ?= /usr/x86_64-w64-mingw32/include/ddk

# UBSan without a runtime library: each finding raises an invalid-instruction exception.
ifeq ($(SANITIZE),1)
SANITIZE_FLAGS := -fsanitize=undefined -fsanitize-undefined-trap-on-error
endif

all: bloghv_wkfuzz.sys trigger_wkfuzz.exe

bloghv_wkfuzz.sys: bloghv_wkfuzz.c bloghv_wkfuzz_ioctl.h
	$(MINGW_CC) -DBLOGHV_COVERAGE -fsanitize-coverage=trace-pc,trace-cmp -I. -I.. -O2 -g -Wall -Wextra -fno-stack-protector -mno-red-zone $(SANITIZE_FLAGS) \
	  -D_WIN64 -D_AMD64_ -D__INTRINSIC_DEFINED_InterlockedBitTestAndSet \
	  -I$(DDK_INC) \
	  -shared -nostdlib \
	  -Wl,--subsystem,native -Wl,--image-base,0x140000000 \
	  -Wl,--dynamicbase -Wl,--nxcompat -Wl,--file-alignment,0x200 \
	  -Wl,--section-alignment,0x1000 -Wl,--entry,DriverEntry \
	  -Wl,--exclude-all-symbols \
	  bloghv_wkfuzz.c -lntoskrnl -lhal -o bloghv_wkfuzz.sys

trigger_wkfuzz.exe: trigger_wkfuzz.c bloghv_wkfuzz_ioctl.h
	$(MINGW_CC) -O2 -Wall -Wextra trigger_wkfuzz.c -o trigger_wkfuzz.exe

clean:
	rm -f bloghv_wkfuzz.sys trigger_wkfuzz.exe
