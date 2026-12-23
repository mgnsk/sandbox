# antigravity.* with the real agy, against a stand-in for the Gemini API
# (agy-model.py) that has it run a command: that agy still takes the
# sandbox's plugin, and still reads its hooks' answers the way they're meant.
# agy changes both between releases.
{ evalSandbox, pkgs }:
let
  inherit (pkgs) lib;
  agy =
    settings:
    lib.getExe (
      lib.findFirst (p: lib.getName p == "antigravity-cli-sandbox") null
        (evalSandbox {
          inherit pkgs;
          modules = [
            {
              antigravity = {
                enable = true;
                rules = "antigravity rules";
                inherit settings;
              };
            }
          ];
        }).packages
    );
  asking = agy { };
  proceeding = agy { toolPermission = "always-proceed"; };
in
pkgs.runCommand "sandbox-agy-check"
  {
    nativeBuildInputs = [
      pkgs.curl
      pkgs.jq
      pkgs.python3
    ];
  }
  ''
    # The placeholder of guards.geminiApiKey, which has the wrapper put agy on
    # the key.
    export GEMINI_API_KEY=sandbox-placeholder GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8080

    # run AGY COMMAND: a session in which the model runs COMMAND. Leaves the
    # requests in requests.json and the command's result in result.
    run() {
      rm -rf home requests.json
      mkdir -p home work
      COMMAND=$2 python3 ${./agy-model.py} 8080 "$PWD/requests.json" &
      model=$!
      curl -s --retry 20 --retry-connrefused --retry-delay 1 -o /dev/null "$GOOGLE_GEMINI_BASE_URL"
      (cd work && HOME=$OLDPWD/home timeout 60 "$1" -p 'run it' </dev/null) || echo "agy: exit $?"
      kill $model
      wait $model || true
      jq -r '.contents[].parts[] | .functionResponse // empty | .response | .output // .error' \
        requests.json > result
      echo "$2:"; cat result
    }

    # A command the hooks pass runs, and the sandbox's rules are loaded.
    run ${proceeding} 'echo ran-$((40 + 2))'
    grep -q ran-42 result
    grep -q 'antigravity rules' requests.json

    # One they deny doesn't, and the model is told why.
    run ${proceeding} 'gh auth login; echo ran-$((40 + 2))'
    grep -q 'Never log gh' result
    ! grep -q ran-42 result

    # Passing isn't allowing: agy's own permissions still ask, which without
    # a terminal is a refusal.
    run ${asking} 'echo ran-$((40 + 2))'
    test -s requests.json
    ! grep -q ran-42 result
    touch $out
  ''
