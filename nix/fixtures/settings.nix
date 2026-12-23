# A user's sandbox settings, for nix/config-check.nix.
{ ... }:
{
  hostPorts = [ "5432" ];
  allowNet = [ "tailscale" ];
  guards.wayland.globals.zwp_tablet_manager_v2 = false;
  guards.geminiApiKey.tokenCommand = "op read op://v/gemini/key";
  profiles.work = {
    paths = [ "~/work" ];
    guards.claudeApiKey.tokenCommand = "op read op://v/claude/key";
    guards.geminiApiKey.tokenCommand = "op read op://v/gemini/work";
  };
}
