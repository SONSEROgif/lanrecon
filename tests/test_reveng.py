import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import reveng  # noqa: E402


def test_commands_all():
    cmds = reveng.commands_for("/tmp/sample", "all")
    labels = {c[0] for c in cmds}
    assert {"file", "sha256", "strings", "elf-header",
            "binwalk", "exiftool"} <= labels


def test_commands_info_only():
    labels = {c[0] for c in reveng.commands_for("/tmp/sample", "info")}
    assert "file" in labels
    assert "strings" not in labels
    assert "binwalk" not in labels


def test_check_tools_has_file():
    tools = reveng.check()
    assert "file" in tools
    assert set(tools) == {"file", "sha256sum", "stat", "strings",
                          "readelf", "objdump", "binwalk", "exiftool",
                          "r2", "ghidra"}


def test_deep_has_r2():
    labels = {c[0] for c in reveng.commands_for("/tmp/sample", "deep")}
    assert "r2" in labels
    assert "strings" in labels


def test_r2_argv():
    argv = reveng.r2_argv("/tmp/sample")
    assert argv[0] == "r2"
    assert "pdf @ main" in " ".join(argv)


def test_ghidra_argv():
    joined = " ".join(reveng.ghidra_argv("/tmp/sample"))
    assert "-postScript" in joined
    assert "Decompile.java" in joined
