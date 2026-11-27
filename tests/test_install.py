import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_install_sh_present():
    path = os.path.join(ROOT, "install.sh")
    assert os.path.exists(path)
    text = open(path, encoding="utf-8").read()
    assert "apt-get" in text
    assert "vendor" in text
    assert "--with-ghidra" in text
    assert "--skip-rust" in text


def test_deps_cover_web_recon():
    import deps
    for tool in ("gobuster", "ffuf", "subfinder", "amass", "nuclei",
                 "theHarvester", "responder", "hashcat", "r2", "binwalk",
                 "hcxdumptool", "rclone"):
        assert tool in deps.APT_PKGS, tool


def test_examples_exist():
    for name in ("lanrecon.conf.example.json", "scope.example.json",
                 "wifi_scope.example.json", "my_objects.example.json"):
        assert os.path.exists(os.path.join(ROOT, name)), name


def test_install_md():
    text = open(os.path.join(ROOT, "INSTALL.md"), encoding="utf-8").read()
    assert "./install.sh" in text
