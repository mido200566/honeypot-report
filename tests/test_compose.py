"""Fail if someone edits the Compose file in a way that could expose Cowrie."""
from pathlib import Path

COMPOSE = (Path(__file__).parent.parent / "docker-compose.yml").read_text(encoding="utf-8")


def test_nothing_is_published_or_privileged():
    for forbidden in ["ports:", "network_mode", "privileged", "docker.sock", "cap_add"]:
        assert forbidden not in COMPOSE


def test_network_is_internal_and_isolated():
    assert "internal: true" in COMPOSE
    assert "gateway_mode_ipv4: isolated" in COMPOSE


def test_images_are_pinned_by_digest():
    images = [line for line in COMPOSE.splitlines() if line.strip().startswith("image:")]
    assert images and all("@sha256:" in line for line in images)
