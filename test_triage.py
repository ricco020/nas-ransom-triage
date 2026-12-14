import os, tempfile, time, zlib
import nas_ransom_triage as t

def test_detects_encrypted_and_skips_normal():
    with tempfile.TemporaryDirectory() as d:
        for i in range(3):
            open(f"{d}/doc{i}.txt", "w").write("hello world " * 1000)
        open(f"{d}/photo.jpg", "wb").write(b"\xff\xd8\xff" + os.urandom(8000))
        for i in range(5):
            open(f"{d}/enc{i}.docx.deadbolt", "wb").write(os.urandom(8000))
        open(f"{d}/!!!READ_ME.txt", "w").write("pay")
        r = t.scan(d)
        assert r["files"] == 10
        assert len(r["enc"]) == 5
        assert len(r["notes"]) == 1

def test_clean_dir():
    with tempfile.TemporaryDirectory() as d:
        open(f"{d}/a.txt", "w").write("abc " * 3000)
        assert t.scan(d)["enc"] == []
