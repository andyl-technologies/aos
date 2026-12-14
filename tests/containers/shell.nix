##! Checks the shared interactive shell defaults without a container daemon.
{
  pkgs,
  lib,
  fzf ? pkgs.fzf,
}: let
  bashrc = pkgs.writeTextFile {
    name = "aos-shell-test-bashrc";
    text = import ../../pkgs/system/_aos-host-policy/bashrc-text.nix {
      inherit lib fzf;
      completionFiles = ["${pkgs.apm}/share/bash-completion/completions/apm"];
    };
  };
  inputrc = pkgs.writeTextFile {
    name = "aos-shell-test-inputrc";
    text = import ../../pkgs/system/_aos-host-policy/inputrc-text.nix;
  };
  interactiveAssertions = pkgs.writeTextFile {
    name = "aos-shell-test-interactive";
    text =
      ''
        BASHRC=${lib.escapeShellArg "${bashrc}"}
      ''
      + builtins.readFile ./_shell-interactive-assertions.bash;
  };
in
  pkgs.runCommand "aos-container-shell-check" {} ''
    export HOME="$TMPDIR/home"
    export USER=root
    export LC_ALL=C
    export INPUTRC=${inputrc}
    export __ETC_PROFILE_DONE=1
    mkdir -p "$HOME"

    for terminal in xterm-256color dumb; do
      TERM="$terminal" ${pkgs.bash}/bin/bash \
        --noprofile --rcfile ${bashrc} -ic '. ${interactiveAssertions}' \
        > "$TMPDIR/interactive-output" 2> "$TMPDIR/interactive-errors"
      test "$(cat "$TMPDIR/interactive-output")" = PASS
    done

    # Explicit sourcing from scripts must neither print nor change shell state.
    ${pkgs.bash}/bin/bash --noprofile --norc -c '
      PS1=sentinel
      . ${bashrc}
      test "$PS1" = sentinel
      test -z "''${__AOS_BASHRC_DONE:-}"
    ' > "$TMPDIR/noninteractive-output" 2> "$TMPDIR/noninteractive-errors"
    test ! -s "$TMPDIR/noninteractive-output"
    test ! -s "$TMPDIR/noninteractive-errors"

    # Exercise the source-built matcher without requiring a terminal widget.
    test -s ${fzf}/share/fzf/key-bindings.bash
    printf '%s\n' 'irrelevant command' 'unique history command with spaces' \
      | ${fzf}/bin/fzf --filter 'unique history' > "$TMPDIR/fzf-selection"
    test "$(cat "$TMPDIR/fzf-selection")" = 'unique history command with spaces'

    mkdir -p "$out"
    printf '%s\n' PASS > "$out/result"
  ''
