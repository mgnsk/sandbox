package launcher

import (
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// titleTerms are the $TERM prefixes of terminals that take a title (OSC 2)
// and keep a stack of them (XTWINOPS 22/23): xterm's and its kin, and
// tmux's and screen's, where it's the pane's title. The managed
// /etc/bashrc knows the same ones.
var titleTerms = []string{
	"xterm", "rxvt", "alacritty", "foot", "kitty", "wezterm", "ghostty",
	"st-", "konsole", "gnome", "vte", "tmux", "screen",
}

// titleTerminal says whether out is a terminal that takes a title.
func titleTerminal(out *os.File, termEnv string) bool {
	if !term.IsTerminal(int(out.Fd())) {
		return false
	}
	for _, prefix := range titleTerms {
		if strings.HasPrefix(termEnv, prefix) {
			return true
		}
	}
	return false
}

// setTitle saves the terminal's title and titles it name, whatever runs
// inside - a command such as claude sends none, and no prompt of the
// sandbox's ever does it. The returned func puts the saved title back.
// name is a host name (see hostName): nothing a terminal would read as an
// escape.
func setTitle(out io.Writer, name string) (restore func()) {
	_, _ = io.WriteString(out, "\033[22;0t\033]2;"+name+"\033\\")
	return func() { _, _ = io.WriteString(out, "\033[23;0t") }
}
