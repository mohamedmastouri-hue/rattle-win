CC      := gcc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0A00 -DWIN32_LEAN_AND_MEAN
LDFLAGS := -static
LIBS    := -lbcrypt -lsynchronization

.PHONY: all clean test-unit test

all: build/rattle-win.exe build/rattle2exe.exe build/test_m1.exe build/test_m1_extra.exe build/test_win_helpers.exe build/test_win_regressions.exe

build:
	cmd /C "if not exist build mkdir build"

build/elf64.o: src/elf64.c src/elf64.h | build
	$(CC) $(CFLAGS) -c src/elf64.c -o build/elf64.o

build/x86_scan.o: src/x86_scan.c src/x86_scan.h | build
	$(CC) $(CFLAGS) -c src/x86_scan.c -o build/x86_scan.o

build/trampoline.o: src/trampoline.S | build
	$(CC) -c src/trampoline.S -o build/trampoline.o

build/win_sys.o: src/win_sys.c src/win_sys.h src/elf64.h src/x86_scan.h | build
	$(CC) $(CFLAGS) -mfsgsbase -c src/win_sys.c -o build/win_sys.o

build/rattle-win.exe: src/main.c src/bundle_fmt.h build/elf64.o build/x86_scan.o build/trampoline.o build/win_sys.o
	$(CC) $(CFLAGS) $(LDFLAGS) -municode src/main.c build/elf64.o build/x86_scan.o build/trampoline.o build/win_sys.o -o build/rattle-win.exe $(LIBS)

build/rattle2exe.exe: src/bundler.c src/bundle_fmt.h build/elf64.o
	$(CC) $(CFLAGS) $(LDFLAGS) -municode src/bundler.c build/elf64.o -o build/rattle2exe.exe

build/test_m1.exe: tests/test_m1.c build/elf64.o build/x86_scan.o
	$(CC) $(CFLAGS) $(LDFLAGS) tests/test_m1.c build/elf64.o build/x86_scan.o -o build/test_m1.exe

build/test_m1_extra.exe: tests/test_m1_extra.c build/elf64.o build/x86_scan.o
	$(CC) $(CFLAGS) $(LDFLAGS) tests/test_m1_extra.c build/elf64.o build/x86_scan.o -o build/test_m1_extra.exe

build/test_win_helpers.exe: tests/test_win_helpers.c build/win_sys.o build/elf64.o build/x86_scan.o build/trampoline.o
	$(CC) $(CFLAGS) $(LDFLAGS) tests/test_win_helpers.c build/win_sys.o build/elf64.o build/x86_scan.o build/trampoline.o -o build/test_win_helpers.exe $(LIBS)

build/test_win_regressions.exe: tests/test_win_regressions.c build/win_sys.o build/elf64.o build/x86_scan.o build/trampoline.o
	$(CC) $(CFLAGS) $(LDFLAGS) tests/test_win_regressions.c build/win_sys.o build/elf64.o build/x86_scan.o build/trampoline.o -o build/test_win_regressions.exe $(LIBS)

test-unit: build/test_m1.exe build/test_m1_extra.exe build/test_win_helpers.exe build/test_win_regressions.exe
	./build/test_m1.exe
	./build/test_m1_extra.exe
	./build/test_win_helpers.exe
	./build/test_win_regressions.exe

test: all
	powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_all.ps1

clean:
	cmd /C "del /Q build\*.o build\*.exe 2>NUL"
