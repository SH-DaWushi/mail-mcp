"""PyInstaller console entry: dispatch workers before importing the MCP server."""

if __name__ == "__main__":
    import multiprocessing

    multiprocessing.freeze_support()

    import os

    # A minimal stdio host may omit USERNAME. exchangelib calls getpass.getuser()
    # when importing its unused discovery cache; the fallback 'pwd' is Unix-only.
    # This is a cache label, not an identity for login, access control or DPAPI.
    if not os.environ.get('USERNAME'):
        os.environ['USERNAME'] = 'mail-mcp-local'

    # Do not let the launching application's .env, Python plugins, or telemetry
    # configuration change the selected transport or load external providers.
    for key in tuple(os.environ):
        if key.startswith(("FASTMCP_", "PYDANTIC_", "OTEL_")) or key in {
            "PYTHONBREAKPOINT", "PYTHONTZPATH", "PYTZ_TZDATADIR",
        }:
            del os.environ[key]
    os.environ.update(
        FASTMCP_ENV_FILE=os.devnull,
        FASTMCP_CHECK_FOR_UPDATES="off",
        FASTMCP_TRANSPORT="stdio",
        PYDANTIC_DISABLE_PLUGINS="__all__",
        PYTHON_DOTENV_DISABLED="1",
    )

    from server import main

    raise SystemExit(main())
