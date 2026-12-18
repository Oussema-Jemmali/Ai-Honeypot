from honeypot.services.http_service import build_response, route


def test_login_page():
    status, body, _, _ = route("GET", "/")
    assert status == "200 OK" and "Router Administration" in body


def test_unknown_paths_are_404():
    for p in ("/admin", "/etc/passwd", "/../../etc/passwd", "/cgi-bin/login.cgi", "/favicon.ico"):
        status, body, _, _ = route("GET", p)
        assert status.startswith("404") and "404 - Not Found" in body


def test_odd_methods():
    status, _, _, extra = route("PUT", "/x")
    assert status.startswith("405") and "GET" in extra["Allow"]
    assert route("FOO", "/")[0].startswith("501")


def test_options_and_robots():
    assert "Allow" in route("OPTIONS", "/")[3]
    assert route("GET", "/robots.txt")[2] == "text/plain"


def test_failed_login_never_echoes_input():
    status, body, _, _ = route("POST", "/login")
    assert "Invalid username or password" in body and "<script>" not in body


def test_headers_have_date_and_length():
    raw = build_response("abc").decode()
    assert "Date: " in raw and "Content-Length: 3" in raw and "Server: " in raw
    head = build_response("abc", head_only=True).decode()
    assert head.endswith("\r\n\r\n") and "abc" not in head
