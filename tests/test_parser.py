from src.models import EventType
from src.parser import LogParser


def test_parse_failed_password_existing_user():
    line = (
        "Dec 10 07:13:43 LabSZ sshd[24227]: Failed password for root "
        "from 5.36.59.76 port 42393 ssh2"
    )
    entry = LogParser().parse_line(line)

    assert entry is not None
    assert entry.ip == "5.36.59.76"
    assert entry.username == "root"
    assert entry.event_type is EventType.FAILED_PASSWORD
    assert entry.timestamp.year == 2016


def test_parse_failed_password_invalid_user():
    line = (
        "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user "
        "webmaster from 173.234.31.186 port 38926 ssh2"
    )
    entry = LogParser().parse_line(line)

    assert entry is not None
    assert entry.ip == "173.234.31.186"
    assert entry.username == "webmaster"
    assert entry.event_type is EventType.FAILED_PASSWORD_INVALID_USER


def test_parse_successful_authentication():
    line = (
        "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu "
        "from 119.137.62.142 port 49116 ssh2"
    )
    entry = LogParser().parse_line(line)

    assert entry is not None
    assert entry.ip == "119.137.62.142"
    assert entry.username == "fztu"
    assert entry.event_type is EventType.ACCEPTED_PASSWORD


def test_parse_other_authentication_events():
    lines = {
        "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186":
            EventType.INVALID_USER,
        "Dec 10 07:13:31 LabSZ sshd[24227]: pam_unix(sshd:auth): authentication failure; "
        "logname= uid=0 euid=0 tty=ssh ruser= rhost=5.36.59.76  user=root":
            EventType.AUTHENTICATION_FAILURE,
        "Dec 10 08:24:40 LabSZ sshd[24363]: Failed none for invalid user 0 "
        "from 5.188.10.180 port 49811 ssh2":
            EventType.FAILED_NONE,
        "Dec 10 06:55:48 LabSZ sshd[24200]: Connection closed by 173.234.31.186 [preauth]":
            EventType.CONNECTION_CLOSED,
        "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for "
        "ns.example.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!":
            EventType.POSSIBLE_BREAK_IN,
    }

    for line, expected_type in lines.items():
        entry = LogParser().parse_line(line)
        assert entry is not None
        assert entry.event_type is expected_type


def test_parse_malformed_line_returns_none():
    assert LogParser().parse_line("this is not an SSH log line") is None


def test_parser_counters(tmp_path):
    log_file = tmp_path / "small.log"
    log_file.write_text(
        "Dec 10 07:13:43 LabSZ sshd[24227]: Failed password for root "
        "from 5.36.59.76 port 42393 ssh2\n"
        "broken line\n"
        "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu "
        "from 119.137.62.142 port 49116 ssh2\n"
        "another broken line\n",
        encoding="utf-8",
    )

    parser = LogParser()
    entries = list(parser.parse_file(log_file))

    assert len(entries) == 2
    assert parser.total_lines == 4
    assert parser.recognized_lines == 2
    assert parser.ignored_lines == 2
