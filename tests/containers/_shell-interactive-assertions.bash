# Interactive shell assertions extracted from tests/containers/shell.nix.
# Embedded via builtins.readFile after BASHRC path export.

set -e
shopt -q histappend checkwinsize cmdhist
test "$HISTSIZE" -eq 10000
test "$HISTFILESIZE" -eq 20000
test "$HISTCONTROL" = ignoreboth
test "${PROMPT_COMMAND[0]}" = __aos_sync_history
complete -p cd | grep -F -- '-d' >/dev/null
complete -p apm | grep -F -- '-F _apm' >/dev/null
bind -q clear-screen | grep -F '"\C-l"' >/dev/null
bind -v | grep -Fx 'set echo-control-characters off' >/dev/null

# These invocations lack a tty, so reverse search remains readline-native.
! declare -F __fzf_history__ >/dev/null
bind -q reverse-search-history | grep -F '"\C-r"' >/dev/null

COMP_WORDS=(apm ins)
COMP_CWORD=1
_apm apm ins apm
test "${COMPREPLY[*]}" = install

# The prompt's nonprinting spans must be bracketed for readline's width.
case "$TERM" in
  dumb)
    test "$PS1" = '[\u@\h:\w]\$ '
    ! alias ls >/dev/null 2>&1
    bind -v | grep -Fx 'set colored-stats off' >/dev/null
    ;;
  *)
    if [ "$UID" -eq 0 ]; then
      [[ "$PS1" == *'\[\e[1;31m\]'* ]]
    else
      [[ "$PS1" == *'\[\e[1;32m\]'* ]]
    fi
    [[ "$PS1" == *'\[\e[0m\]'* ]]
    alias ls | grep -F -- '--color=auto' >/dev/null
    bind -v | grep -Fx 'set completion-ignore-case on' >/dev/null
    ;;
esac

# Sourcing twice must not duplicate history hooks or override customization.
PS1='custom prompt> '
bind '"\C-l": redraw-current-line'
. "$BASHRC"
test "$PS1" = 'custom prompt> '
bind -q redraw-current-line | grep -F '"\C-l"' >/dev/null
test "${#PROMPT_COMMAND[@]}" -eq 1
printf '%s\n' PASS
