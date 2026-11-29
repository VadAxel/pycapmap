"""database/clean_ip.py"""

import importlib.util
import os
import stat

spec = importlib.util.spec_from_file_location(
    "clean_ip", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "database", "clean_ip.py"))
clean_ip = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clean_ip)


def test_removes_duplicates_and_junk(tmp_path, capsys):
    path = tmp_path / "list.txt"
    path.write_bytes(b"# caf\xe9 list\n1.2.3.4\n1.2.3.4\n5.6.7.8 # note \xff\nnot an ip\n\n10.0.0.0/8\n010.0.0.0/8\n2001:db8::1\n2001:DB8::1\n")
    assert clean_ip.main(["x", str(path)]) == 0
    assert path.read_bytes() == b"# caf\xe9 list\n1.2.3.4\n5.6.7.8 # note \xff\n\n10.0.0.0/8\n2001:db8::1\n"   # bytes survive
    assert "removed 2 duplicates and 2 invalid" in capsys.readouterr().out
    assert clean_ip.main(["x", str(path)]) == 0 and "already clean" in capsys.readouterr().out
    assert not os.path.exists(str(path) + ".tmp")


def test_symlink_and_permissions_are_kept(tmp_path):
    real = tmp_path / "shared" / "bad.txt"
    real.parent.mkdir()
    real.write_text("1.1.1.1\n1.1.1.1\n")
    os.chmod(real, 0o640)
    link = tmp_path / "badip.txt"
    os.symlink(real, link)
    assert clean_ip.main(["x", str(link)]) == 0
    assert os.path.islink(link) and real.read_text() == "1.1.1.1\n"
    assert stat.S_IMODE(os.stat(real).st_mode) == 0o640
