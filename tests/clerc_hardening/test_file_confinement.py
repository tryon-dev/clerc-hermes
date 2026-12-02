"""File tools in hardened mode: workspace-confined, documents/ read-only, writes versioned and audited."""

import json
import os

import pytest

import tools.file_tools  # noqa: F401  (registers read_file / write_file / search_files)
from clerc_hardening import files, policy
from tools.registry import registry


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    (root / "documents").mkdir(parents=True)
    (root / "clerc").mkdir()
    (root / "documents" / "model.txt").write_text("contrat type")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    sandbox = tmp_path / "cwd"
    sandbox.mkdir()
    monkeypatch.chdir(sandbox)  # a run without the patch must not write relative to the checkout
    monkeypatch.setenv("HOME", str(sandbox))
    monkeypatch.setenv(policy.HARDENED_ENV, "1")
    monkeypatch.setenv(files.ROOT_ENV, str(root))
    monkeypatch.setenv(files.AUDIT_ENV, str(tmp_path / "audit" / "writes.jsonl"))
    return root


def call(name, **args):
    return json.loads(registry.dispatch(name, args, task_id="t1", session_id="s1"))


def audit_lines(tmp_path):
    path = tmp_path / "audit" / "writes.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_write_under_clerc_creates_the_file_and_one_audit_line(workspace, tmp_path):
    result = call("write_file", path="clerc/contrat.md", content="v1")
    assert result["success"] and result["path"] == "clerc/contrat.md" and result["versioned"] is False
    assert (workspace / "clerc" / "contrat.md").read_text() == "v1"
    (line,) = audit_lines(tmp_path)
    assert line["written"].endswith("clerc/contrat.md") and line["session_id"] == "s1" and line["bytes"] == 2


def test_writing_an_existing_path_never_overwrites_it(workspace, tmp_path):
    call("write_file", path="clerc/contrat.docx", content="v1")
    second = call("write_file", path="clerc/contrat.docx", content="v2")
    third = call("write_file", path="clerc/contrat.docx", content="v3")
    assert second["path"] == "clerc/contrat-v2.docx" and second["versioned"] is True
    assert third["path"] == "clerc/contrat-v3.docx"
    assert (workspace / "clerc" / "contrat.docx").read_text() == "v1"
    assert (workspace / "clerc" / "contrat-v2.docx").read_text() == "v2"
    assert len(audit_lines(tmp_path)) == 3


def test_documents_is_read_only_for_writes_but_readable(workspace, tmp_path):
    refused = call("write_file", path="documents/model.txt", content="overwritten")
    assert "read-only" in refused["error"]
    assert (workspace / "documents" / "model.txt").read_text() == "contrat type"
    assert "contrat type" in json.dumps(call("read_file", path="documents/model.txt"))
    assert audit_lines(tmp_path) == []


@pytest.mark.parametrize("path", ["../outside.txt", "clerc/../documents/new.txt", "/etc/cron.d/x", "~/x", "new.txt"])
def test_writes_outside_clerc_are_refused(workspace, path, tmp_path):
    assert "error" in call("write_file", path=path, content="x")
    assert not (workspace / "new.txt").exists() and not (workspace / "documents" / "new.txt").exists()


def test_a_symlink_inside_clerc_cannot_lead_out_of_the_workspace(workspace, tmp_path):
    os.symlink(tmp_path, workspace / "clerc" / "escape")
    assert "error" in call("write_file", path="clerc/escape/pwned.txt", content="x")
    assert not (tmp_path / "pwned.txt").exists()
    assert "error" in call("read_file", path="clerc/escape/outside.txt")


def test_a_symlinked_file_is_never_followed_by_a_write(workspace, tmp_path):
    os.symlink(tmp_path / "outside.txt", workspace / "clerc" / "link.txt")
    assert "error" in call("write_file", path="clerc/link.txt", content="x")
    assert (tmp_path / "outside.txt").read_text() == "secret"


@pytest.mark.parametrize("path", ["/etc/passwd", "../outside.txt", "/proc/self/environ"])
def test_reads_outside_the_workspace_are_refused(workspace, path):
    assert "outside the workspace" in call("read_file", path=path)["error"]


def test_search_is_confined_and_defaults_to_the_workspace(workspace):
    assert "outside the workspace" in call("search_files", pattern="x", path="/etc")["error"]
    assert "model.txt" in json.dumps(call("search_files", pattern="*.txt", target="files"))


def test_no_tool_can_delete_or_move_a_file():
    assert not {"delete_file", "move_file", "patch", "terminal"} & policy.ALLOWED_TOOLS


def test_failed_audit_leaves_no_file(workspace, monkeypatch):
    monkeypatch.setattr(files, "_audit", lambda record: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        files.write_file({"path": "clerc/a.txt", "content": "x"}, {})
    assert not (workspace / "clerc" / "a.txt").exists()


def test_unhardened_write_file_is_not_intercepted(tmp_path, monkeypatch):
    monkeypatch.delenv(policy.HARDENED_ENV, raising=False)
    assert policy.pre_dispatch("write_file", {"path": "/tmp/x", "content": "y"}, {}) == (
        {"path": "/tmp/x", "content": "y"}, None)
