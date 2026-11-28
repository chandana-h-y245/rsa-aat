CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -Iinclude
SRC     := $(wildcard src/*/*.c)
OBJ     := $(SRC:.c=.o)

.PHONY: all test vectors clean

all: build/test_main

build/test_main: $(OBJ) tests/test_main.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^

vectors:
	python3 ref/gen_vectors.py

test: build/test_main
	@test -f tests/vectors.txt || python3 ref/gen_vectors.py
	./build/test_main tests/vectors.txt

clean:
	rm -rf build $(OBJ)
