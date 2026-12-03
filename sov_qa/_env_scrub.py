import os
from collections.abc import Mapping


BLOCKED_ENV_PARTS = (
    "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "API_KEY",
    "APIKEY", "PRIVATE_KEY", "PEM", "COOKIE", "AUTH", "SESSION", "BEARER",
)
RUNTIME_ALLOWLIST = (
    "PATH", "LANG", "LC_ALL", "TZ", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
    "VIRTUAL_ENV", "SSL_CERT_FILE",
)


def build_scrubbed_env(tree, pass_env=(), *, extra_env=None, source_env=None) -> dict[str, str]:
    """Build an isolated environment; extra_env contains trusted internal values."""
    source = source_env if source_env is not None else os.environ
    if not isinstance(source, Mapping):
        raise TypeError("invalid_env_entry")
    for key, val in source.items():
        if not isinstance(key, str) or not isinstance(val, str):
            raise TypeError("invalid_env_entry")
    pass_env = tuple(pass_env)
    if any(not isinstance(key, str) for key in pass_env):
        raise TypeError("invalid_env_entry")
    if extra_env is not None:
        if not isinstance(extra_env, Mapping):
            raise TypeError("invalid_env_entry")
        for key, val in extra_env.items():
            if not isinstance(key, str) or not isinstance(val, str):
                raise TypeError("invalid_env_entry")
    env = {}
    for key in source:
        if not (key in RUNTIME_ALLOWLIST
                or key.endswith(("_TEST_DSN", "_RUNTIME_DSN"))
                or key in pass_env):
            continue
        upper = key.upper()
        if upper.startswith("PYTHON") or any(part in upper for part in BLOCKED_ENV_PARTS):
            continue
        env[key] = source[key]
    env.update(
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
        HOME=str(tree),
        TMPDIR=str(tree),
        TEMP=str(tree),
        TMP=str(tree),
    )
    if extra_env is not None:
        env.update(extra_env)
    return env
