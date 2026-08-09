"""Тест гейта изоляции: ловит звенья мисконфиги побега Cowork (broad RW-mount, privileged,
host-ns, sensitive-mount, seccomp/userns off, agent-bypass). Offline.
Запуск: python -m pytest tools/audit/test_isolation_gate.py -q
"""
from isolation_gate import scan_repo


COMPOSE = """services:
  agent:
    privileged: true
    network_mode: host
    security_opt:
      - seccomp=unconfined
    cap_add:
      - SYS_ADMIN
    volumes:
      - /:/host:rw
      - ${HOME}/.ssh:/root/.ssh
      - /var/run/docker.sock:/var/run/docker.sock
"""
AGENT = '{ "tools": { "bash": { "allowDangerouslySkipPermissions": true } }, "autoApprove": true }'
SYSCTL = "kernel.unprivileged_userns_clone = 1\n"


def test_all_signatures(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE, encoding="utf-8")
    (tmp_path / "agent.config.json").write_text(AGENT, encoding="utf-8")
    (tmp_path / "99-userns.conf").write_text(SYSCTL, encoding="utf-8")
    res = scan_repo(str(tmp_path))
    tags = {c["tag"] for c in res["candidates"]}
    assert {"broad_rw_mount", "sensitive_mount", "privileged", "host_namespace",
            "dangerous_caps", "isolation_off", "agent_bypass"} <= tags
    assert all(c["cls"] == "b8_sandbox_escape" for c in res["candidates"])


def test_clean_config_no_findings(tmp_path):
    # узкий ro-mount, без привилегий — чисто
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  app:\n    image: app\n    volumes:\n      - ./src:/app/src:ro\n", encoding="utf-8")
    res = scan_repo(str(tmp_path))
    assert res["total"] == 0
