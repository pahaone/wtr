//go:build windows

package console

import (
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

var (
	modkernel32      = syscall.NewLazyDLL("kernel32.dll")
	procAllocConsole = modkernel32.NewProc("AllocConsole")
	procFreeConsole  = modkernel32.NewProc("FreeConsole")
)

// TestOpenRestoreCodePage verifies that Open switches the console to UTF-8 and
// Restore puts the original code page back. The code page belongs to the whole
// console session and survives the process: leaving it at 65001 breaks the
// shell afterwards (cmd.exe loses its command history — the up-arrow key).
func TestOpenRestoreCodePage(t *testing.T) {
	// A console of our own, so the test does not depend on how the test binary
	// was started (its stdout may be a pipe). If the process already has a
	// console, AllocConsole fails — that is fine, we use the existing one.
	procAllocConsole.Call()
	h, err := windows.CreateFile(
		windows.StringToUTF16Ptr("CONOUT$"),
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Skipf("no console available: %v", err)
	}
	defer procFreeConsole.Call()

	// Point the standard output at the console so Open() sees a TTY. The test
	// binary itself keeps writing through its original os.Stdout handle.
	if err := windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, h); err != nil {
		t.Fatalf("SetStdHandle: %v", err)
	}

	origCP, err := windows.GetConsoleOutputCP()
	if err != nil {
		t.Fatalf("GetConsoleOutputCP: %v", err)
	}

	c, err := Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !c.tty {
		t.Fatal("Open: expected the console to be detected as a TTY")
	}
	if cp, _ := windows.GetConsoleOutputCP(); cp != cpUTF8 {
		t.Fatalf("after Open: code page = %d, want %d (UTF-8)", cp, cpUTF8)
	}

	c.Restore()
	if cp, _ := windows.GetConsoleOutputCP(); cp != origCP {
		t.Fatalf("after Restore: code page = %d, want %d", cp, origCP)
	}
}

// TestRestoreClearsVirtualTerminalInput verifies the self-heal: even when the
// console already has ENABLE_VIRTUAL_TERMINAL_INPUT set before wtr starts (left
// behind by an earlier or aborted run), Restore must clear it. With that bit on,
// the console delivers arrow keys as ESC [ A bytes and cmd.exe prints "^[[A"
// instead of recalling command history (PowerShell's PSReadLine is unaffected).
func TestRestoreClearsVirtualTerminalInput(t *testing.T) {
	procAllocConsole.Call()
	hIn, err := windows.CreateFile(
		windows.StringToUTF16Ptr("CONIN$"),
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Skipf("no console input available: %v", err)
	}
	hOut, err := windows.CreateFile(
		windows.StringToUTF16Ptr("CONOUT$"),
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Skipf("no console output available: %v", err)
	}
	defer procFreeConsole.Call()

	// Point the standard input and output at the console so Open() sees a TTY
	// with a usable input handle.
	if err := windows.SetStdHandle(windows.STD_INPUT_HANDLE, hIn); err != nil {
		t.Fatalf("SetStdHandle input: %v", err)
	}
	if err := windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, hOut); err != nil {
		t.Fatalf("SetStdHandle output: %v", err)
	}

	// Establish a valid base input mode. The console rejects ENABLE_ECHO_INPUT
	// without ENABLE_LINE_INPUT, so force LINE on to keep the combination valid.
	var cur uint32
	if err := windows.GetConsoleMode(hIn, &cur); err != nil {
		t.Skipf("GetConsoleMode: %v", err)
	}
	base := cur | enableLineInput
	if err := windows.SetConsoleMode(hIn, base); err != nil {
		t.Skipf("SetConsoleMode base: %v", err)
	}

	// Pollute: turn on ENABLE_VIRTUAL_TERMINAL_INPUT, the way an aborted run could.
	if err := windows.SetConsoleMode(hIn, base|enableVirtualTerminalInput); err != nil {
		t.Skipf("SetConsoleMode polluted: %v", err)
	}

	c, err := Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !c.tty {
		t.Fatal("Open: expected the console to be detected as a TTY")
	}
	c.RawInput()
	c.Restore()

	var after uint32
	if err := windows.GetConsoleMode(hIn, &after); err != nil {
		t.Fatalf("GetConsoleMode after: %v", err)
	}
	if after&enableVirtualTerminalInput != 0 {
		t.Fatalf("after Restore: ENABLE_VIRTUAL_TERMINAL_INPUT still set (mode %#08x); cmd.exe would print ^[[A", after)
	}
	if after != base {
		t.Fatalf("after Restore: input mode = %#08x, want %#08x (VT cleared)", after, base)
	}
}
