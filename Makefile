CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter -Iinclude
SRC     := $(wildcard src/*/*.c)
OBJ     := $(SRC:.c=.o)

.PHONY: all test vectors bench demo clean

all: build/test_main

build/test_main: $(OBJ) tests/test_main.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^

vectors:
	python3 ref/gen_vectors.py

test: build/test_main
	@test -f tests/vectors.txt || python3 ref/gen_vectors.py
	./build/test_main tests/vectors.txt

# Benchmarks (cost of each countermeasure): own program, kept out of src/ so the
# test build does not pick up its main().
bench: build/bench
	./build/bench

build/bench: $(OBJ) bench/bench.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^

# Live demonstration of every attack and countermeasure (same pattern as bench/).
demo: build/demo
	./build/demo

build/demo: $(OBJ) demo/demo.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -rf build $(OBJ)
