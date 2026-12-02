"""The compose file and the Dockerfile layer keep the API server private and the image hardened."""

from pathlib import Path

import hermes_yaml

from clerc_hardening import egress_proxy

REPO = Path(__file__).resolve().parents[2]
COMPOSE = hermes_yaml.safe_load((REPO / "docker-compose.clerc.yml").read_text())
SERVICE = COMPOSE["services"]["hermes"]


def test_nothing_is_published_to_the_host():
    assert all("ports" not in s for s in COMPOSE["services"].values())
    assert all(s.get("network_mode") != "host" for s in COMPOSE["services"].values())


def test_the_api_network_is_internal_and_there_is_no_dashboard_service():
    assert COMPOSE["networks"]["clerc-hermes-net"]["internal"] is True
    assert set(COMPOSE["services"]) == {"hermes"}
    assert SERVICE["command"] == ["gateway", "run"]


def test_documents_is_mounted_read_only_and_clerc_is_the_only_writable_workspace_mount():
    workspace = [v for v in SERVICE["volumes"] if ":/workspace/" in v]
    assert any(v.endswith(":/workspace/documents:ro") for v in workspace)
    assert [v for v in workspace if not v.endswith(":ro")][0].endswith(":/workspace/clerc")


def test_the_api_key_is_required_and_no_env_file_leaks_other_secrets():
    assert "env_file" not in SERVICE
    for name in ("API_SERVER_KEY", "ANTHROPIC_API_KEY", "CLERC_MCP_TOKEN", "CLERC_MCP_URL"):
        assert SERVICE["environment"][name].startswith("${" + name + ":?")


def test_the_container_drops_privileges():
    assert SERVICE["cap_drop"] == ["ALL"] and "no-new-privileges:true" in SERVICE["security_opt"]


def test_config_and_persona_are_mounted_read_only_outside_hermes_home_and_copied_at_start():
    mounts = SERVICE["volumes"]
    assert "./docker/clerc/config.yaml:/opt/clerc/config.yaml:ro" in mounts
    assert "./docker/clerc/SOUL.md:/opt/clerc/SOUL.md:ro" in mounts
    assert not any(m.endswith(":/opt/data/config.yaml:ro") for m in mounts)
    script = (REPO / "docker/clerc/cont-init.d/005-clerc-config").read_text()
    assert 'cp /opt/clerc/config.yaml "$home/config.yaml"' in script and "0444" in script
    assert "005-clerc-config" in (REPO / "Dockerfile.clerc").read_text()


def test_the_image_layer_bakes_hardened_mode_and_loopback_chromium():
    dockerfile = (REPO / "Dockerfile.clerc").read_text()
    assert "CLERC_HARDENED=1" in dockerfile and "clerc_hardening/HARDENED" in dockerfile
    assert "HERMES_DASHBOARD=0" in dockerfile
    run = (REPO / "docker/clerc/s6-rc.d/clerc-chromium/run").read_text()
    assert "--remote-debugging-address=127.0.0.1" in run and "--incognito" in run


def test_chromium_keeps_its_popup_blocker():
    run = (REPO / "docker/clerc/s6-rc.d/clerc-chromium/run").read_text()
    assert "popup-blocking" not in run  # the flag tests presence, not value: even =false turns the blocker off


def test_chromium_starts_with_an_empty_environment_under_its_own_user():
    run = (REPO / "docker/clerc/s6-rc.d/clerc-chromium/run").read_text()
    assert "with-contenv" not in run  # with-contenv would hand it the three secrets of the container
    assert "env -i" in run and "s6-setuidgid chromium" in run
    assert not any(name in run for name in ("ANTHROPIC", "API_SERVER", "CLERC_MCP", "HERMES_"))
    assert "useradd" in (REPO / "Dockerfile.clerc").read_text() and "chromium" in (REPO / "Dockerfile.clerc").read_text()


def test_chromium_sends_every_request_through_the_filtering_proxy_loopback_included():
    run = (REPO / "docker/clerc/s6-rc.d/clerc-chromium/run").read_text()
    assert "--proxy-server=http://127.0.0.1:3128" in run
    assert "--proxy-bypass-list=<-loopback>" in run  # without it Chromium reaches loopback directly
    assert "direct://" not in run  # no fallback around the proxy
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in run
    assert (REPO / "docker/clerc/s6-rc.d/clerc-chromium/dependencies.d/clerc-egress-proxy").exists()


def test_the_filtering_proxy_is_its_own_unprivileged_loopback_service():
    service = REPO / "docker/clerc/s6-rc.d/clerc-egress-proxy"
    run = (service / "run").read_text()
    assert (service / "type").read_text().strip() == "longrun" and (service / "dependencies.d/base").exists()
    assert "env -i" in run and "with-contenv" not in run
    assert "s6-setuidgid egress" in run and "s6-setuidgid chromium" not in run  # not the browser's user
    assert "--port 3128" in run and "egress_proxy.py" in run
    assert egress_proxy.LISTEN_HOST == "127.0.0.1"
    dockerfile = (REPO / "Dockerfile.clerc").read_text()
    assert "useradd -r -l -u 10002" in dockerfile and "nologin egress" in dockerfile
    assert "contents.d/clerc-egress-proxy" in dockerfile and "clerc-egress-proxy/run" in dockerfile


def test_the_proxy_audits_into_a_directory_only_it_can_write():
    run = (REPO / "docker/clerc/s6-rc.d/clerc-egress-proxy/run").read_text()
    assert "--audit /var/lib/clerc-egress-audit/refusals.jsonl" in run
    script = (REPO / "docker/clerc/cont-init.d/006-clerc-egress-audit").read_text()
    assert "chown egress:egress" in script and "0750" in script
    assert any(v.endswith(":/var/lib/clerc-egress-audit") for v in SERVICE["volumes"])
    assert "006-clerc-egress-audit" in (REPO / "Dockerfile.clerc").read_text()
