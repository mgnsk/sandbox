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
// sandbox's ever does it. Under tmux or screen (termEnv) it names the
// window too. The returned func puts the saved title back, and gives the
// window back to tmux's automatic naming: there's no stack of window
// names, and the prompt inside may have named it as well. name is a host
// name (see hostName): nothing a terminal would read as an escape.
func setTitle(out io.Writer, termEnv, name string) (restore func()) {
	set, reset := "\033[22;0t\033]2;"+name+"\033\\", "\033[23;0t"
	if strings.HasPrefix(termEnv, "tmux") || strings.HasPrefix(termEnv, "screen") {
		set += "\033k" + name + "\033\\"
		reset += "\033k\033\\"
	}
	_, _ = io.WriteString(out, set)
	return func() { _, _ = io.WriteString(out, reset) }
}
