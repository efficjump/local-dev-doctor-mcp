import pytest

from local_dev_doctor_mcp.cli import main, parser


def test_parser_defaults_to_stdio() -> None:
    assert parser().parse_args([]).transport == "stdio"


def test_main_runs_selected_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class Server:
        def run(self, *, transport: str) -> None:
            calls.append(transport)

    monkeypatch.setattr("sys.argv", ["local-dev-doctor-mcp", "--transport", "streamable-http"])
    monkeypatch.setattr("local_dev_doctor_mcp.cli.create_server", lambda **_: Server())
    main()
    assert calls == ["streamable-http"]
