"""Generate shell completion scripts from the argument parser."""

import argparse


def _subcommands(parser: argparse.ArgumentParser) -> dict[str, list[str]]:
    """Return {command: [option strings]} from the parser's subparsers."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            result = {}
            for name, sub in action.choices.items():
                options: list[str] = []
                for opt in sub._actions:
                    options.extend(o for o in opt.option_strings if o.startswith("--"))
                result[name] = sorted(set(options))
            return result
    return {}


def bash_script(parser: argparse.ArgumentParser) -> str:
    commands = _subcommands(parser)
    cases = "\n".join(
        '        %s) opts="%s" ;;' % (name, " ".join(opts)) for name, opts in sorted(commands.items())
    )
    return """_ctfkit() {
    local cur cmd opts
    cur="${COMP_WORDS[COMP_CWORD]}"
    cmd="${COMP_WORDS[1]}"
    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "%s" -- "$cur") )
        return
    fi
    case "$cmd" in
%s
        *) opts="" ;;
    esac
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
}
complete -F _ctfkit ctfkit
""" % (" ".join(sorted(commands)), cases)


def zsh_script(parser: argparse.ArgumentParser) -> str:
    commands = _subcommands(parser)
    cases = "\n".join(
        "        %s) _arguments %s ;;" % (
            name, " ".join("'%s'" % o for o in opts) if opts else "'*:file:_files'")
        for name, opts in sorted(commands.items())
    )
    return """#compdef ctfkit
_ctfkit() {
    local -a commands
    commands=(%s)
    if (( CURRENT == 2 )); then
        _describe 'command' commands
        return
    fi
    case "$words[2]" in
%s
    esac
}
_ctfkit "$@"
""" % (" ".join("'%s'" % c for c in sorted(commands)), cases)


def _run(args: argparse.Namespace) -> None:
    from .cli import build_parser
    parser = build_parser()
    print((bash_script if args.shell == "bash" else zsh_script)(parser), end="")


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("completion", help="print a shell completion script")
    p.add_argument("shell", choices=("bash", "zsh"))
    p.set_defaults(func=_run)
