# adc-monitor — build + inject/flash the ADC-monitor shellcode by named config.
#
# A config is a TOML preset under configs/ (see configs/bd0053-pwm.toml).
# Select one with CONFIG=<name>.
#
#   make build     CONFIG=bd0053-pwm   # generate build/bd0053-pwm/shellcode.{bin,elf}
#   make loadram   CONFIG=bd0053-pwm   # build, then inject into RAM and run (volatile)
#   make flash     CONFIG=bd0053-pwm   # build, then flash for persistent boot
#   make query     CONFIG=bd0053-pwm   # read live firmware state over SWD (no halt)
#   make list                          # list available configs
#   make clean                         # remove build/
#
# loadram/flash/query ensure the SWD GDB server (init.sh -> 127.0.0.1:1337) is
# up first, starting it if needed. `make server-restart` forces a fresh probe
# bring-up. The Glasgow SWD port defaults to B0/B1; override per-run with
# SWCLK=A0 SWDIO=A1 make loadram (the ports are symmetric).

PYTHON       ?= python3
CONFIG       ?= bd0053-pwm
CONFIG_DIR   ?= configs
BUILD_ROOT   ?= build

CONFIG_FILE  := $(CONFIG_DIR)/$(CONFIG).toml
OUT_DIR      := $(BUILD_ROOT)/$(CONFIG)
BIN          := $(OUT_DIR)/shellcode.bin
ELF          := $(OUT_DIR)/shellcode.elf

# Extra args appended to the underlying tools (overridable on the command line):
#   make build CONFIG=... GEN_ARGS="--deep-sleep-timeout 2"
GEN_ARGS     ?=
LOADRAM_ARGS ?=
FLASH_ARGS   ?= --verify --init-clocks

.PHONY: build loadram flash query list clean help server server-restart check-config

help:
	@echo "Targets: build | loadram | flash | query | list | clean   (CONFIG=$(CONFIG))"
	@echo "Configs:"; $(MAKE) --no-print-directory list

# Fail early with a friendly message when the selected config is missing.
check-config:
	@test -f "$(CONFIG_FILE)" || { echo "error: config '$(CONFIG)' not found in $(CONFIG_DIR)/ (see 'make list')"; exit 1; }

# Build the shellcode image for the selected config.
build: check-config
	$(PYTHON) adc_monitor_generator.py --config $(CONFIG_FILE) --save-output $(OUT_DIR) $(GEN_ARGS)

# Bring up the SWD GDB server if nothing is listening on its port yet.
server:
	sh ensure_gdb_server.sh

# Force a fresh probe bring-up (after power-cycling the board or probe).
server-restart:
	sh ensure_gdb_server.sh --restart

# Inject into RAM and run — the fast, flash-free dev loop.
loadram: build server
	$(PYTHON) inject_and_run.py $(BIN) $(LOADRAM_ARGS)

# Flash for persistent boot across resets (uses the .elf for auto-detected geometry).
flash: build server
	$(PYTHON) shellcode-bootloader/flash_and_run.py $(ELF) $(FLASH_ARGS)

# Read live firmware state without halting.
query: build server
	$(PYTHON) query_state.py $(ELF)

list:
	@ls -1 $(CONFIG_DIR)/*.toml 2>/dev/null | xargs -n1 basename 2>/dev/null | sed 's/\.toml$$//' || echo "  (no configs in $(CONFIG_DIR)/)"

clean:
	rm -rf $(BUILD_ROOT)
