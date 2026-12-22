"""Drives the Hermes plugin as `hippius-mem install` laid it out, against the
real binary its sidecar names. `argv`: the author's and a teammate's Hermes home.

Run by `tests/integration/hermes_plugin_cli.rs`, which reads the JSON printed.
"""

import importlib.util
import json
import sys
from pathlib import Path


def provider(home: Path):
    plugin = home / "plugins" / "hippius-mem"
    spec = importlib.util.spec_from_file_location(
        "hippius_mem_plugin",
        plugin / "__init__.py",
        submodule_search_locations=[str(plugin)],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    loaded = module.HippiusMemProvider()
    loaded.initialize("session", hermes_home=str(home))
    return loaded


def main() -> None:
    author_home, teammate_home = (Path(arg) for arg in sys.argv[1:3])
    out = {}

    author = provider(author_home)
    try:
        for name, body in (("old", "evict the oldest"), ("new", "evict the least used")):
            stored = author.handle_tool_call(
                "remember",
                {
                    "note_type": "decision",
                    "summary": "quokka-cache eviction policy",
                    "body": body,
                    "force": True,
                },
            )
            out[name] = json.loads(stored)["id"]
        author.handle_tool_call(
            "link", {"from": out["new"], "to": out["old"], "rel": "supersedes"}
        )
        out["prefetch"] = author.prefetch("quokka-cache eviction policy")
        out["brief"] = author.system_prompt_block()
    finally:
        author.shutdown()

    teammate = provider(teammate_home)
    try:
        note = json.loads(teammate.handle_tool_call("get", {"id": out["old"]}))
        out["blind_redact"] = teammate.handle_tool_call("redact", {"id": out["old"]})
        out["redact"] = teammate.handle_tool_call(
            "redact", {"id": out["old"], "expected_version": note["version"]}
        )
        out["after"] = teammate.prefetch("quokka-cache eviction policy")
    finally:
        teammate.shutdown()
    print(json.dumps(out))


main()
