import io

from quantersign import Intent
from quantersign import cli
from quantersign.approvals import APPROVED, REJECTED, ApprovalQueue


def make_request(home):
    queue = ApprovalQueue(str(home / "approvals.db"))
    intent = Intent.create("bank.transfer", {"amount": 10000, "currency": "USD", "to": "City Power"}, audience="g")
    queue.submit(intent)
    return queue, intent.id


def test_approve_signs_when_user_types_y(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("QUANTERSIGN_HOME", str(tmp_path))
    assert cli.main(["keygen"]) == 0
    queue, request_id = make_request(tmp_path)
    monkeypatch.setattr(cli, "_open_tty", lambda: io.StringIO("y\n"))
    assert cli.main(["approve"]) == 0
    assert "$100.00 USD" in capsys.readouterr().out
    assert queue.get(request_id).status == APPROVED


def test_anything_but_y_rejects(tmp_path, monkeypatch):
    monkeypatch.setenv("QUANTERSIGN_HOME", str(tmp_path))
    cli.main(["keygen"])
    queue, request_id = make_request(tmp_path)
    monkeypatch.setattr(cli, "_open_tty", lambda: io.StringIO("yes please\n"))
    cli.main(["approve"])
    assert queue.get(request_id).status == REJECTED


def test_approve_refuses_without_a_terminal(tmp_path, monkeypatch):
    monkeypatch.setenv("QUANTERSIGN_HOME", str(tmp_path))
    cli.main(["keygen"])
    queue, request_id = make_request(tmp_path)
    monkeypatch.setattr(cli, "_open_tty", lambda: None)
    assert cli.main(["approve"]) == 1
    assert queue.get(request_id).status == "pending"


def test_keygen_does_not_overwrite(tmp_path, monkeypatch):
    monkeypatch.setenv("QUANTERSIGN_HOME", str(tmp_path))
    assert cli.main(["keygen"]) == 0
    assert cli.main(["keygen"]) == 1


def test_token_is_long_private_and_not_overwritten(tmp_path, monkeypatch):
    monkeypatch.setenv("QUANTERSIGN_HOME", str(tmp_path))
    assert cli.main(["token"]) == 0
    path = tmp_path / "gateway.token"
    assert len(path.read_text().strip()) >= 32
    assert (path.stat().st_mode & 0o777) == 0o600
    assert cli.main(["token"]) == 1
