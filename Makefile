CC = gcc
CFLAGS = -fPIC -O3 -Wall -Wextra
LIBS = -lcrypto -lm

all: libraes.so test_app

libraes.so: raes_lib.o
	$(CC) -shared -o $@ $^ $(LIBS)

raes_lib.o: raes_lib.c raes_lib.h
	$(CC) $(CFLAGS) -c $< -o $@

test_app: main.c libraes.so
	$(CC) $(CFLAGS) $< -L. -lraes $(LIBS) -o $@

clean:
	rm -f *.o *.so test_app

.PHONY: all clean
