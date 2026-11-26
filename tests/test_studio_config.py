from pathlib import Path

import pytest

from src.cli import resolve_studio_runtime_config


def test_studio_runtime_defaults_preserve_local_behavior():
    config = resolve_studio_runtime_config(environ={"PORT": "10000"})

    assert config.host == "127.0.0.1"
    assert config.port == 8765
    assert config.data_root == Path("data/simulation_studio")
    assert config.username is None
    assert config.password is None


def test_render_runtime_uses_port_storage_auth_and_allowed_hostname():
    password = "test-only-render-password-long-enough"
    config = resolve_studio_runtime_config(
        environ={
            "RENDER": "true",
            "PORT": "10000",
            "DATA_ROOT": "/var/data/simulation_studio",
            "NIDS_STUDIO_USERNAME": "studio-operator",
            "NIDS_STUDIO_PASSWORD": password,
            "RENDER_EXTERNAL_HOSTNAME": "nids-studio.onrender.com",
            "NIDS_ALLOWED_HOSTS": "studio.example.test, other.example.test",
        }
    )

    assert config.host == "0.0.0.0"
    assert config.port == 10000
    assert config.data_root == Path("/var/data/simulation_studio")
    assert config.username == "studio-operator"
    assert config.password == password
    assert config.allowed_hosts == (
        "nids-studio.onrender.com",
        "other.example.test",
        "studio.example.test",
    )
    assert password not in repr(config)


def test_render_runtime_fails_closed_without_authentication_or_storage():
    with pytest.raises(ValueError, match="NIDS_STUDIO_USERNAME"):
        resolve_studio_runtime_config(
            environ={
                "RENDER": "true",
                "PORT": "10000",
                "DATA_ROOT": "/var/data/simulation_studio",
                "RENDER_EXTERNAL_HOSTNAME": "nids-studio.onrender.com",
            }
        )

    with pytest.raises(ValueError, match="DATA_ROOT"):
        resolve_studio_runtime_config(
            environ={
                "RENDER": "true",
                "PORT": "10000",
                "NIDS_STUDIO_USERNAME": "studio-operator",
                "NIDS_STUDIO_PASSWORD": "test-only-render-password-long-enough",
                "RENDER_EXTERNAL_HOSTNAME": "nids-studio.onrender.com",
            }
        )


def test_render_runtime_rejects_weak_password_and_invalid_port():
    with pytest.raises(ValueError, match="16"):
        resolve_studio_runtime_config(
            environ={
                "RENDER": "true",
                "PORT": "10000",
                "DATA_ROOT": "/var/data/studio",
                "NIDS_STUDIO_USERNAME": "studio-operator",
                "NIDS_STUDIO_PASSWORD": "short",
                "RENDER_EXTERNAL_HOSTNAME": "nids-studio.onrender.com",
            }
        )

    with pytest.raises(ValueError, match="PORT"):
        resolve_studio_runtime_config(environ={"PORT": "not-a-port"})
