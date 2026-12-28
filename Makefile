# ML Database - GNU make build (Linux, WSL, macOS; g++ or clang++ with C++20).
#
#   make                 release build of the programs into ./build
#   make test            build and run the test program
#   make BUILD=/tmp/ndb  build somewhere else (a path without spaces)
#   make SAN=1 BUILD=build-san
#                        build with AddressSanitizer and UndefinedBehaviorSanitizer
#   make TSAN=1 BUILD=build-tsan
#                        build with ThreadSanitizer
#   make EXTRA=-DNDB_PORTABLE BUILD=build-portable
#                        without the AVX2 and SHA versions of the inner loops (src/simd.cpp)
#
# Programs: ml-database (the command-line program), ndb_tests, and ml-database-hooks:
# the same command-line program compiled with -DNDB_TEST_HOOKS, which lets the environment
# variable NDB_FAULT arm one fault-injection point. Only the command-line tests use it; the
# ordinary ml-database has no such entry.
#
# No external dependencies.

CXX      ?= g++
OPT      ?= -O2
BUILD    ?= build
WARN     := -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion
CXXFLAGS := -std=c++20 $(OPT) $(WARN) -pthread $(EXTRA)
LDFLAGS  := -pthread

ifneq ($(words $(BUILD)),1)
$(error BUILD must be a path without spaces: "$(BUILD)")
endif

ifeq ($(SAN),1)
CXXFLAGS += -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
LDFLAGS  += -fsanitize=address,undefined
endif

LIB_SRC := src/crypto.cpp src/simd.cpp src/text.cpp src/platform.cpp src/net.cpp src/cells.cpp src/archive.cpp src/query.cpp
ifeq ($(TSAN),1)
CXXFLAGS += -g -fsanitize=thread
LDFLAGS  += -fsanitize=thread
endif

LIB_OBJ := $(patsubst src/%.cpp,$(BUILD)/%.o,$(LIB_SRC))
HEADERS := $(wildcard src/*.hpp)
# Objects are rebuilt when the compiler or its flags change (for example SAN=1 after a
# plain build in the same directory), not only when a source changes.
FLAGS   := $(BUILD)/.flags

.PHONY: all test clean FORCE

all: $(BUILD)/ml-database $(BUILD)/ml-database-hooks $(BUILD)/ndb_tests

$(BUILD):
	mkdir -p $(BUILD)

$(FLAGS): FORCE | $(BUILD)
	@echo '$(CXX) $(CXXFLAGS) $(LDFLAGS)' | cmp -s - $@ || echo '$(CXX) $(CXXFLAGS) $(LDFLAGS)' > $@

FORCE:

$(BUILD)/%.o: src/%.cpp $(HEADERS) $(FLAGS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/main_hooks.o: src/main.cpp $(HEADERS) $(FLAGS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -DNDB_TEST_HOOKS -c $< -o $@

$(BUILD)/ndb_tests.o: tests/ndb_tests.cpp $(HEADERS) $(FLAGS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/ml-database: $(LIB_OBJ) $(BUILD)/main.o
	$(CXX) $^ $(LDFLAGS) -o $@

$(BUILD)/ml-database-hooks: $(LIB_OBJ) $(BUILD)/main_hooks.o
	$(CXX) $^ $(LDFLAGS) -o $@

$(BUILD)/ndb_tests: $(LIB_OBJ) $(BUILD)/ndb_tests.o
	$(CXX) $^ $(LDFLAGS) -o $@

test: $(BUILD)/ndb_tests
	$(BUILD)/ndb_tests $(BUILD)/test-work

clean:
	rm -rf $(BUILD)
