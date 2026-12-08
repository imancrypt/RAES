CC        = gcc
CPPFLAGS  = -Iinclude
CFLAGS    = -O3 -march=native -funroll-loops -fPIC -Wall -Wextra -Wpedantic \
            -fstack-protector-strong -D_FORTIFY_SOURCE=2
LIBS      = -lcrypto
LDFLAGS   = -Wl,-z,relro,-z,now

BUILDDIR  = build
LIBDIR    = lib
PYDIR     = src

.PHONY: all clean install-dev

all: $(LIBDIR)/libraes_v6.so $(LIBDIR)/libraesr.so

$(BUILDDIR) $(LIBDIR):
	mkdir -p $@

$(BUILDDIR)/raes_gcmsiv.o: src/native/raes_gcmsiv.c include/raes/raes_gcmsiv.h | $(BUILDDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILDDIR)/raes_v6.o: src/native/raes_v6.c include/raes/raes_v6.h include/raes/raes_gcmsiv.h | $(BUILDDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILDDIR)/raes_riemann.o: src/native/raes_riemann.c include/raes/raes_riemann.h | $(BUILDDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(LIBDIR)/libraes_v6.so: $(BUILDDIR)/raes_v6.o $(BUILDDIR)/raes_gcmsiv.o | $(LIBDIR)
	$(CC) -shared -o $@ $^ $(LDFLAGS) $(LIBS)

$(LIBDIR)/libraesr.so: $(BUILDDIR)/raes_riemann.o | $(LIBDIR)
	$(CC) -shared -o $@ $^ $(LDFLAGS) $(LIBS)

install-dev:
	python3 -m pip install -e .

clean:
	rm -rf $(BUILDDIR) $(LIBDIR)
	find $(PYDIR) -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf *.egg-info
	rm -f *.spec
