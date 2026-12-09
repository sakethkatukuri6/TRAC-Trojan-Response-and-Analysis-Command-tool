"""Compose must pass CAPE credentials and safety attestation to pipeline hosts."""
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
COMPOSE_SERVICES = {
    "docker-compose.yml": ("api", "console"),
    "m8_ui_devops/devops/docker-compose.yml": ("m7-core-api", "m8-ui"),
}
EXPECTED_CAPE_ENV = {
    "TRAC_CAPE_URL": "${TRAC_CAPE_URL:-}",
    "TRAC_CAPE_TOKEN": "${TRAC_CAPE_TOKEN:-}",
    "TRAC_CAPE_SNAPSHOT_REVERTED": "${TRAC_CAPE_SNAPSHOT_REVERTED:-false}",
}


def test_compose_files_forward_cape_settings_to_pipeline_services():
    for relative_path, service_names in COMPOSE_SERVICES.items():
        compose_path = ROOT / relative_path
        compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

        for service_name in service_names:
            environment = compose["services"][service_name]["environment"]
            for name, expected in EXPECTED_CAPE_ENV.items():
                assert environment.get(name) == expected, (
                    f"{relative_path}:{service_name} must forward {name}"
                )
