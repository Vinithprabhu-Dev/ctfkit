import shutil
import subprocess
import unittest

from ctfkit import completion
from ctfkit.cli import build_parser


class CompletionTests(unittest.TestCase):
    def test_subcommands_include_flags(self):
        commands = completion._subcommands(build_parser())
        self.assertIn("--brute", commands["caesar"])
        self.assertIn("--json", commands["hashid"])
        self.assertIn("completion", commands)

    def test_bash_script_lists_every_command(self):
        script = completion.bash_script(build_parser())
        for name in completion._subcommands(build_parser()):
            self.assertIn(name, script)
        self.assertIn("complete -F _ctfkit ctfkit", script)

    def test_zsh_script_header(self):
        self.assertTrue(completion.zsh_script(build_parser()).startswith("#compdef ctfkit"))

    @unittest.skipUnless(shutil.which("bash"), "bash not installed")
    def test_bash_script_is_valid_syntax(self):
        script = completion.bash_script(build_parser())
        result = subprocess.run(["bash", "-n"], input=script.encode(), capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
