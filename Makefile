# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# titan2-fingerprint user space: t2-fpd (HAL daemon), t2-fp (its CLI client, -B the
# stand-alone bring-up mode), t2-fprintd (fprintd-compatible D-Bus front end), t2-fpctl
# (its client), t2-haptic (the vibration motor, for tests and scripts), t2-fp-semtest +
# libt2semtest.so (do a bionic library's semaphores work through the loader), pam_t2fp.so + t2-fp-pam-helper (lock screen PIN <-> fingerprint,
# subpackage titan2-fingerprint-pam), the test scripts, the OpenRC services (t2-teed, t2-fpd,
# t2-fprintd) and the vendor-root drop-ins for t2-vendor-setup.
#
#   make                 everything (needs bionic_translation-dev, dbus-dev, linux-pam-dev,
#                        linux-headers)
#   make FAKE_ONLY=1     t2-fpd and t2-fp without libdl_bio (simulated HAL only, t2-fpd -F):
#                        PC tests
#   make dist            titan2-fingerprint.tar.gz for aports/titan2-fingerprint
#
# VENDOR_RUNTIME: the t2-hal / bionic_exe sources of titan2-vendor-runtime. Default: a
# checkout of titan2-tools next to this one:
#   git clone https://github.com/Serlk/titan2-tools ../titan2-tools
# The Alpine package uses the installed copy (titan2-vendor-runtime-dev):
#   make VENDOR_RUNTIME=/usr/share/titan2-vendor-runtime/src
VENDOR_RUNTIME ?= ../titan2-tools/tools/titan2-vendor-runtime
CC ?= gcc
CFLAGS ?= -O2 -g -Wall
CPPFLAGS += -Iinclude -Isrc -I$(VENDOR_RUNTIME) -I$(VENDOR_RUNTIME)/include
PKG_CONFIG ?= pkg-config
DBUS_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags dbus-1)
DBUS_LIBS ?= $(shell $(PKG_CONFIG) --libs dbus-1)
PREFIX ?= /usr
DESTDIR ?=
SHARE = $(DESTDIR)$(PREFIX)/share/titan2-vendor-runtime

ifeq ($(FAKE_ONLY),1)
BIONIC_OBJS = bionic_stub.o
BIONIC_LIBS =
else
BIONIC_OBJS = bionic_exe.o
BIONIC_LIBS = -ldl_bio
endif

BINS =
ifneq ($(FAKE_ONLY),1)
BINS += t2-fp-semtest libt2semtest.so
endif
BINS += t2-fp t2-fpd t2-fprintd t2-fpctl pam_t2fp.so t2-fp-pam-helper t2-haptic

all: $(BINS)

%.o: src/%.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

t2-hal.o: $(VENDOR_RUNTIME)/t2-hal.c $(VENDOR_RUNTIME)/t2-hal.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

bionic_exe.o: $(VENDOR_RUNTIME)/bionic_exe.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

t2-fp: t2-fp.o t2-fphal.o t2-hal.o $(BIONIC_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(BIONIC_LIBS) -lpthread

t2-fp-semtest: t2-fp-semtest.o t2-hal.o bionic_exe.o
	$(CC) $(LDFLAGS) -o $@ $^ -ldl_bio -lpthread

# The test library is what the loader sees of any bionic library: no host libc, no startup
# files, undefined sem_* imports, DT_NEEDED libc.so (an empty stand-in satisfies the link; the
# loader maps the name to its own libc replacement), both hash tables, plain RELA relocations.
semtest-stub/libc.so:
	mkdir -p semtest-stub
	$(CC) -shared -nostdlib -Wl,-soname,libc.so -o $@ -x c /dev/null

libt2semtest.so: src/semtest-module.c semtest-stub/libc.so
	$(CC) -O2 -fPIC -ffreestanding -fno-builtin -fno-stack-protector -fvisibility=hidden \
		-shared -nostdlib -Wl,-soname,$@ -Wl,--hash-style=both -Wl,-z,nopack-relative-relocs \
		-Wl,--no-as-needed -o $@ src/semtest-module.c semtest-stub/libc.so

t2-fpd: t2-fpd.o t2-fphal.o t2-hal.o fake_hal.o $(BIONIC_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(BIONIC_LIBS) -lpthread

t2-fprintd.o t2-fpctl.o: CPPFLAGS += $(DBUS_CFLAGS)

t2-fprintd: t2-fprintd.o
	$(CC) $(LDFLAGS) -o $@ $^ $(DBUS_LIBS)

t2-fpctl: t2-fpctl.o
	$(CC) $(LDFLAGS) -o $@ $^ $(DBUS_LIBS)

pam_t2fp.so: pam/pam_t2fp.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -fPIC -shared $(LDFLAGS) -o $@ $< -lpam -lpthread

t2-haptic: src/t2-haptic.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

t2-fp-pam-helper: pam/t2-fp-pam-helper.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $(DBUS_CFLAGS) $(LDFLAGS) -o $@ $< $(DBUS_LIBS)

t2-fp.o t2-fpd.o t2-fphal.o fake_hal.o: src/t2-fphal.h $(VENDOR_RUNTIME)/t2-hal.h
t2-fp-semtest.o: $(VENDOR_RUNTIME)/t2-hal.h
t2-fpd.o fake_hal.o: src/fake_hal.h

install: all
	install -Dm755 t2-fp $(DESTDIR)$(PREFIX)/bin/t2-fp
	install -Dm755 t2-fpd $(DESTDIR)$(PREFIX)/bin/t2-fpd
	install -Dm755 t2-fprintd $(DESTDIR)$(PREFIX)/bin/t2-fprintd
	install -Dm755 t2-fpctl $(DESTDIR)$(PREFIX)/bin/t2-fpctl
	install -Dm755 t2-haptic $(DESTDIR)$(PREFIX)/bin/t2-haptic
	install -Dm755 t2-fp-semtest $(DESTDIR)$(PREFIX)/bin/t2-fp-semtest
	install -Dm755 libt2semtest.so $(DESTDIR)$(PREFIX)/lib/titan2-fingerprint/libt2semtest.so
	install -Dm755 files/t2-fp-touchtest $(DESTDIR)$(PREFIX)/bin/t2-fp-touchtest
	install -Dm755 files/t2-fp-sessiontest $(DESTDIR)$(PREFIX)/bin/t2-fp-sessiontest
	install -Dm755 files/t2-fp-matchtest $(DESTDIR)$(PREFIX)/bin/t2-fp-matchtest
	install -Dm755 files/t2-fp-screenofftest $(DESTDIR)$(PREFIX)/bin/t2-fp-screenofftest
	install -Dm755 files/t2-fp-debuglog $(DESTDIR)$(PREFIX)/bin/t2-fp-debuglog
	install -Dm644 hooks/screen-lock/t2_fp_unlock.py $(DESTDIR)$(PREFIX)/share/titan2-fingerprint/python/t2_fp_unlock.py
	install -Dm644 hooks/screen-lock/README.md $(DESTDIR)$(PREFIX)/share/doc/titan2-fingerprint/screen-lock.md
	install -Dm755 openrc/t2-teed $(DESTDIR)/etc/init.d/t2-teed
	install -Dm644 openrc/t2-teed.confd $(DESTDIR)/etc/conf.d/t2-teed
	install -Dm755 openrc/t2-fpd $(DESTDIR)/etc/init.d/t2-fpd
	install -Dm644 openrc/t2-fpd.confd $(DESTDIR)/etc/conf.d/t2-fpd
	install -Dm755 openrc/t2-fprintd $(DESTDIR)/etc/init.d/t2-fprintd
	install -Dm644 files/t2-fpd.conf $(DESTDIR)/etc/t2-fpd.conf
	install -Dm644 dbus/t2-fprintd.conf $(DESTDIR)$(PREFIX)/share/dbus-1/system.d/t2-fprintd.conf
	install -Dm644 pam/README.pam $(DESTDIR)$(PREFIX)/share/doc/titan2-fingerprint/README.pam
	install -Dm644 docs/lock-screen.md $(DESTDIR)$(PREFIX)/share/doc/titan2-fingerprint/lock-screen.md
	install -Dm755 pam_t2fp.so $(DESTDIR)$(PREFIX)/lib/security/pam_t2fp.so
	install -Dm755 t2-fp-pam-helper $(DESTDIR)$(PREFIX)/libexec/titan2-fingerprint/t2-fp-pam-helper
	install -Dm644 pam/t2-lockscreen $(DESTDIR)/etc/pam.d/t2-lockscreen
	install -Dm644 pam/t2-lockscreen-fingerprint $(DESTDIR)/etc/pam.d/t2-lockscreen-fingerprint
	install -Dm644 pam/passwd $(DESTDIR)/etc/pam.d/passwd
	for n in 1 2 3 4 5 6; do install -dm1733 $(DESTDIR)/var/lib/t2-lockscreen/faillock/$$n; done
	install -Dm644 udev/90-titan2-fp.rules $(DESTDIR)$(PREFIX)/lib/udev/rules.d/90-titan2-fp.rules
	install -Dm644 files/ff_config.json $(DESTDIR)$(PREFIX)/share/titan2-fingerprint/ff_config.json
	install -Dm644 files/vendor-files.txt $(SHARE)/files.d/fingerprint.txt
	install -Dm644 files/fingerprint.props $(SHARE)/props.d/fingerprint.props

dist:
	tar -C .. --exclude=.git --exclude='*.o' --exclude='$(notdir $(CURDIR))/t2-fp' \
		--exclude='$(notdir $(CURDIR))/t2-fpd' --exclude='$(notdir $(CURDIR))/t2-fprintd' \
		--exclude='$(notdir $(CURDIR))/t2-fpctl' --exclude='$(notdir $(CURDIR))/t2-fp-semtest' \
		--exclude='$(notdir $(CURDIR))/libt2semtest.so' --exclude='$(notdir $(CURDIR))/pam_t2fp.so' \
		--exclude='$(notdir $(CURDIR))/t2-fp-pam-helper' --exclude='$(notdir $(CURDIR))/semtest-stub' \
		--exclude='$(notdir $(CURDIR))/t2-haptic' \
		--exclude='*.tar.gz' --exclude=__pycache__ --owner=0 --group=0 \
		--mtime=@0 --sort=name -czf aports/titan2-fingerprint/titan2-fingerprint.tar.gz \
		--transform 's,^$(notdir $(CURDIR)),titan2-fingerprint,' $(notdir $(CURDIR))

clean:
	rm -f t2-fp t2-fpd t2-fprintd t2-fpctl t2-fp-semtest libt2semtest.so pam_t2fp.so t2-fp-pam-helper t2-haptic *.o
	rm -rf semtest-stub

.PHONY: all install dist clean
