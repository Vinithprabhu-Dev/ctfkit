# Contributing

1. Open an issue or pick one from the roadmap.
2. Add a module in `ctfkit/` that exposes `register(sub)`, add its name to
   `TOOL_MODULES` in `ctfkit/cli.py`.
3. Write tests in `tests/`. Run `python3 -m unittest discover`.
4. Keep it standard library only.
5. One logical change per commit, with a message that says what changed.
