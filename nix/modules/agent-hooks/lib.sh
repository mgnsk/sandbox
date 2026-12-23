# The start of every hook (agent-hooks.nix puts it first, after setting
# $agent to the agent whose hook format it speaks: claude or antigravity).
# Reads the tool call on stdin into $cmd, the command it runs in the shell.
# shellcheck disable=SC2034,SC2154 # agent is set before this, cmd read after

# deny REASON: refuses the call, telling the agent why.
deny() {
	case $agent in
	claude)
		jq -n --arg r "$1" '{hookSpecificOutput: {
			hookEventName: "PreToolUse",
			permissionDecision: "deny",
			permissionDecisionReason: $r
		}}'
		;;
	antigravity) jq -n --arg r "$1" '{decision: "deny", reason: $r}' ;;
	esac
	exit 0
}

# pass: no output is no decision, so the agent's own permissions decide.
pass() {
	exit 0
}

case $agent in
claude) cmd=$(jq -r '.tool_input.command // ""') ;;
antigravity)
	# agy runs the command when a hook fails, so a failure has to be a
	# denial.
	trap '[ $? = 0 ] || deny "The sandbox hook ${0##*/} failed, so the command was not run."' EXIT
	# A call without a command is one this doesn't know how to read.
	cmd=$(jq -er '.toolCall.args.CommandLine | strings')
	;;
esac
