"""Sandbox policy for the shared analysis pipeline.

The emulation sandbox is opt-in and runs only via ``decompai sandbox run``;
the static pipeline records why it did not start automatically.
"""


def sandbox_status(route, static_only):
    if route == "needs_sandbox":
        reason = "Выбран --static-only." if static_only else "Песочница не запускалась; используйте decompai sandbox run."
    else:
        reason = "Запуск не требуется по решению статического этапа."
    return dict(status="skipped", reason=reason)
